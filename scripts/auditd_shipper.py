#!/usr/bin/env python3
"""Per-host auditd log shipper for NetworkVisualizer.

Tails /var/log/audit/audit.log on a monitored Linux host and forwards each
raw line, wrapped in a one-line JSON envelope, over a persistent TCP
connection to the collector's auditd listener
(backend/app/sources/auditd_listener.py, default port 5142).

Why a local tailer over TCP, not audisp-syslog:
  auditd ships a `audisp-syslog` plugin (part of audispd-plugins, installed
  alongside auditd on the real validation box) that can forward audit
  records via syslog instead. It was deliberately not used here:
    - It's a second, separately-configured pipeline (dispatcher plugin
      config, its own syslog facility/priority mapping) on top of auditd's
      own file logging, with its own queue that can drop records under
      load independently of whether the file write succeeds.
    - It still produces one line per audit record (SYSCALL, SOCKADDR, ...
      separately) -- the multi-line correlation problem doesn't go away,
      it just gets a syslog header glued onto each line that would need
      stripping first.
    - Every host already needs *something* installed/configured for this
      to work at all (audisp-syslog is a separate package, not auditd's
      default); a small stdlib-only Python script that just tails a file
      auditd already writes is less to configure per host, which matters
      in a CCDC setting where this gets deployed to several machines in a
      hurry.
  This mirrors the design reasoning CLAUDE.md gives for pfSense filterlog
  over Suricata: use what's already being produced at zero extra cost
  (here: the log file auditd already writes) rather than add another
  moving piece.

Why TCP, matching winlog's listener rather than pfSense's UDP one:
  pfSense's filterlog is one complete record per UDP datagram -- losing a
  packet loses one firewall log line, no correlation to break. An auditd
  network event here is *two* lines (SYSCALL + SOCKADDR) that must both
  arrive to produce one graph edge (see auditd_parser.py); losing either
  one over UDP silently breaks every event it's part of. TCP is used for
  the same reason the winlog listener uses it for NXLog/Winlogbeat output.

Why the JSON envelope (unlike winlog, which ships one complete JSON event
per line):
  A Windows WFP/Sysmon event already names both the source and destination
  address in one record. auditd's connect()/accept() syscalls are the
  opposite: each one's SOCKADDR line only ever carries ONE side of the
  connection (the other side is either not a syscall argument at all, for
  connect()'s local port, or requires correlating back to an earlier
  syscall this stage doesn't attempt, for accept()'s local port -- see
  auditd_parser.py's module docstring for the real captured examples that
  pinned this down). And auditd.conf's `name_format = NONE` (confirmed on
  the validation box) means no hostname is embedded in the raw lines
  either. Something has to supply "which host is this" out of band, and
  the host itself is the one thing certain to know it.

Requires read access to /var/log/audit/audit.log -- root, or a user in the
`adm` group (the file is root:adm 0640 on the validation box's stock
Ubuntu 24.04 auditd install). Run as root (e.g. a root-owned systemd unit)
in practice; this script does not try to self-elevate.
"""

import argparse
import json
import os
import socket
import sys
import time

DEFAULT_AUDIT_LOG = "/var/log/audit/audit.log"
DEFAULT_PORT = 5142
RECONNECT_DELAY_SECONDS = 5.0


def detect_host_ip() -> str:
    """Best-effort guess at this host's own IP.

    Opens a UDP socket "connected" to a public address purely to ask the
    kernel which local interface/IP would be used for outbound traffic --
    no packet is actually sent (UDP connect() just sets a default peer and
    picks a route/local address; see auditd_parser.py's own notes on what
    connect() does and doesn't send). This is a convenience default, not
    guaranteed correct on a multi-homed box -- override with
    NV_AUDITD_HOST_IP or --host-ip when it matters, which it will on any
    box with more than one network-facing interface.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"


def follow(path: str):
    """Yield lines appended to `path`, handling truncation/rotation.

    Minimal tail -F: reopens the file if its inode changes (log rotation)
    or it shrinks (truncation), otherwise just keeps reading from the
    current position. Not as thorough as GNU tail -F, but auditd itself
    rotates audit.log by renaming + creating a fresh file, which this
    handles.
    """
    f = open(path, "r", errors="replace")
    f.seek(0, os.SEEK_END)
    inode = os.fstat(f.fileno()).st_ino

    while True:
        line = f.readline()
        if line:
            yield line
            continue

        time.sleep(0.5)
        try:
            st = os.stat(path)
        except FileNotFoundError:
            continue

        if st.st_ino != inode or st.st_size < f.tell():
            f.close()
            f = open(path, "r", errors="replace")
            inode = os.fstat(f.fileno()).st_ino


def run(collector_host: str, collector_port: int, audit_log: str, host_ip: str) -> None:
    sock = None

    def connect() -> socket.socket:
        while True:
            try:
                s = socket.create_connection((collector_host, collector_port), timeout=10)
                print(f"auditd_shipper: connected to {collector_host}:{collector_port}", file=sys.stderr)
                return s
            except OSError as e:
                print(f"auditd_shipper: connect to {collector_host}:{collector_port} failed "
                      f"({e}); retrying in {RECONNECT_DELAY_SECONDS}s", file=sys.stderr)
                time.sleep(RECONNECT_DELAY_SECONDS)

    sock = connect()
    # One tailer, one long-lived connection: reconnecting per line would
    # make the collector's per-connection correlation buffer (see
    # auditd_listener.py) pointless, since every new connection starts a
    # fresh, empty buffer.
    for line in follow(audit_log):
        line = line.rstrip("\n")
        if not line:
            continue
        payload = (json.dumps({"host_ip": host_ip, "raw": line}) + "\n").encode("utf-8")
        while True:
            try:
                sock.sendall(payload)
                break
            except OSError as e:
                print(f"auditd_shipper: send failed ({e}); reconnecting", file=sys.stderr)
                try:
                    sock.close()
                except OSError:
                    pass
                sock = connect()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collector-host", default=os.environ.get("NV_COLLECTOR_HOST", "127.0.0.1"))
    parser.add_argument("--collector-port", type=int,
                         default=int(os.environ.get("NV_AUDITD_PORT", DEFAULT_PORT)))
    parser.add_argument("--audit-log", default=os.environ.get("NV_AUDIT_LOG", DEFAULT_AUDIT_LOG))
    parser.add_argument("--host-ip", default=os.environ.get("NV_AUDITD_HOST_IP"))
    args = parser.parse_args()

    host_ip = args.host_ip or detect_host_ip()
    print(f"auditd_shipper: shipping {args.audit_log} to "
          f"{args.collector_host}:{args.collector_port} as host_ip={host_ip}", file=sys.stderr)
    run(args.collector_host, args.collector_port, args.audit_log, host_ip)


if __name__ == "__main__":
    main()
