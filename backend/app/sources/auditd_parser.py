import re
from typing import Optional

# Parses Linux auditd's `ausearch`-free raw log format (as written straight
# to /var/log/audit/audit.log, one record per line) for network-relevant
# syscalls: connect, accept, accept4, bind.
#
# Validated against a real box (Ubuntu 24.04, stock `auditd` package) with
# rules:
#   auditctl -a always,exit -F arch=b64 -S connect,accept,bind -k network_connect
#   auditctl -a always,exit -F arch=b64 -S accept4 -k network_connect
# and real traffic (curl to 1.1.1.1 / a local http.server + curl loopback
# and LAN-address requests to generate connect/bind/accept4 respectively).
#
# Two real, confirmed-by-testing findings that shaped this module:
#
# 1. accept4, not accept. The auditd setup guides commonly cited (including
#    this project's own task brief) say "connect, accept, bind at minimum".
#    On this box, a plain `python3 -m http.server` accepting a real TCP
#    connection generated *zero* `type=SYSCALL ... SYSCALL=accept` records
#    even with `accept` in the rule -- glibc/CPython's socket.accept() calls
#    the accept4(2) syscall (syscall number 288 on x86_64), not legacy
#    accept(2) (43), to pass SOCK_CLOEXEC/SOCK_NONBLOCK in one syscall. This
#    is normal on any modern glibc, not specific to Python. Confirmed real
#    line (IPs are this lab's real addresses):
#      type=SYSCALL msg=audit(1795970453.889:13181): arch=c000003e
#      syscall=288 success=yes exit=4 ... comm="python3" ...
#      key="network_connect"ARCH=x86_64 SYSCALL=accept4 ...
#      type=SOCKADDR msg=audit(1795970453.889:13181):
#      saddr=0200DA5C0A0A021E0000000000000000SADDR={ saddr_fam=inet
#      laddr=10.10.2.30 lport=55900 }
#    -> accept4 is in _EDGE_SYSCALLS alongside accept (legacy accept(2) is
#    kept too, for older glibc/static binaries that still use it).
#
# 2. No `type=EOE` records at all on this box (checked: zero in the whole
#    log), even though EOE ("end of event") is the textbook way to know an
#    auditd event's correlated lines are all in. This project's correlation
#    (see auditd_listener.py) therefore does NOT wait for EOE -- it pairs a
#    SYSCALL line with its SOCKADDR line (both tagged with the same
#    `audit(<timestamp>:<serial>)` key) directly, which is all the data this
#    schema needs; CWD/PATH/PROCTITLE/CRED_*/USER_* lines sharing the same
#    key are irrelevant here and are ignored without correlation.
#
# Both findings mean: don't trust the "at minimum" rule list or the EOE
# textbook pattern at face value -- this is what was actually produced by a
# real install, same honesty policy as the pfSense IPv6 field-order fix.
#
# This also depends on `log_format = ENRICHED` in /etc/audit/auditd.conf,
# which was confirmed to be this Ubuntu 24.04 install's stock *default*
# (not something this agent configured). ENRICHED appends a human-readable
# translation to each raw field -- notably `SYSCALL=connect` instead of a
# bare `syscall=42`, and a fully decoded `SADDR={ saddr_fam=inet
# laddr=1.2.3.4 lport=80 }` instead of a raw hex sockaddr blob -- which is
# what makes a regex-based parser (vs. a struct-sockaddr hex decoder)
# reasonable here. A RAW-format install would need auditd.conf changed (and
# auditd restarted) before this parser would see anything; it will loudly
# fail to match (return None) rather than silently misparse hex as text.
#
# Known, intentionally-unhandled gaps (left as None rather than guessed,
# same policy as pfSense's non-tcp/udp fields):
#   - connect()'s SOCKADDR is the *destination* being connected to; the
#     local/source side of the connection (src_ip/src_port here) is not a
#     connect() syscall argument at all (the kernel assigns the ephemeral
#     port), so it can't come from this log line. The per-host shipper
#     supplies the host's own IP out of band for this (see
#     auditd_shipper.py); src_port is left None.
#   - accept()/accept4()'s SOCKADDR is the *remote peer* that connected in
#     (confirmed above: laddr=10.10.2.30 was literally the peer that
#     curled this box, despite the "laddr" enrichment label suggesting
#     "local"). The *local* port actually being listened on isn't in this
#     record either (getting it would mean correlating back to this fd's
#     earlier bind(), which this stage doesn't attempt) -- dst_port is
#     left None for accept-derived records.
#   - connect()'s protocol is assumed "tcp": nothing in a connect() SYSCALL
#     record carries the socket type, and a connected UDP socket (SOCK_DGRAM
#     + connect() to fix a default peer) would be mislabeled. accept()/
#     accept4() don't have this ambiguity -- you can only accept() on a
#     SOCK_STREAM listener -- so "tcp" there is exact, not assumed.
#   - a failed connect() (success=no) is dropped, including the common
#     non-blocking-socket case where exit=-115 (EINPROGRESS) is not a real
#     failure and the connection may complete asynchronously moments later.
#     Not handled in this stage; recorded here rather than silently assumed
#     away.

_AUDIT_KEY_RE = re.compile(r"audit\((\d+\.\d+):(\d+)\)")
_SYSCALL_NAME_RE = re.compile(r"SYSCALL=(\S+)")
_SUCCESS_RE = re.compile(r"\bsuccess=(yes|no)\b")
_COMM_RE = re.compile(r'comm="([^"]*)"')
_SADDR_INET_RE = re.compile(r"SADDR=\{\s*saddr_fam=(inet6?)\s+laddr=(\S+)\s+lport=(\d+)")

# Syscalls this normalizer turns into a graph edge. bind() is deliberately
# excluded even though the auditd rule above also watches it: a bind() call
# names only the local side of a socket that has no peer yet, and this
# project's graph model (backend/app/graph_state.py) is edge-only (every
# record needs a src *and* a dst) -- there's no second party to pair it
# with. The rule still captures it as a cheap signal for a possible future
# "this host just opened a listening port" feature; this module just has
# nothing to do with it yet (see auditd_listener.py for where that's
# dropped quietly, not loudly -- it's expected, not a parse failure).
EDGE_SYSCALLS = {"connect", "accept", "accept4"}

# A real finding from live validation (not in the original docstring's list,
# found while smoke-testing the real shipper against the live audit.log):
# sshd's own re-exec'd per-connection child process periodically calls
# connect() with the wildcard any-address (0.0.0.0 or ::) and port 22 as
# some internal self-referential operation -- not a connection to any real
# peer. Confirmed real line:
#   type=SYSCALL ... SYSCALL=connect ... comm="sshd" ...
#   type=SOCKADDR ...: SADDR={ saddr_fam=inet6 laddr=:: lport=22 }
# Without filtering this, the graph would show phantom edges to "0.0.0.0"
# and "::" nodes that aren't real hosts. Rejected generically (any syscall,
# not just sshd's) since an unspecified address is never a real peer.
_UNSPECIFIED_ADDRS = {"0.0.0.0", "::"}


def audit_key(line: str) -> Optional[str]:
    """Extract the `audit(<timestamp>:<serial>)` correlation key from a line.

    The serial number is a single global, monotonically increasing counter
    in the kernel audit subsystem (not per-process, not per-syscall-type),
    so (timestamp, serial) uniquely identifies one kernel-side audit event
    for the lifetime of this boot -- confirmed by the real captured log
    never repeating a serial across unrelated concurrent processes.
    """
    m = _AUDIT_KEY_RE.search(line)
    if not m:
        return None
    return f"{m.group(1)}:{m.group(2)}"


def parse_syscall_line(line: str) -> Optional[dict]:
    """Pull syscall name + outcome out of a `type=SYSCALL` line.

    Returns None for any non-SYSCALL line, or a SYSCALL line that somehow
    lacks the ENRICHED `SYSCALL=` tag (see module docstring on log_format).
    """
    if "type=SYSCALL" not in line:
        return None
    name_m = _SYSCALL_NAME_RE.search(line)
    success_m = _SUCCESS_RE.search(line)
    if not name_m or not success_m:
        return None
    comm_m = _COMM_RE.search(line)
    return {
        "syscall": name_m.group(1),
        "success": success_m.group(1) == "yes",
        "comm": comm_m.group(1) if comm_m else None,
    }


def parse_sockaddr_line(line: str) -> Optional[dict]:
    """Pull the decoded address out of a `type=SOCKADDR` line.

    Returns None for any non-SOCKADDR line, and also for SOCKADDR lines
    that resolve to something other than an IPv4/IPv6 endpoint (AF_UNIX
    paths, AF_NETLINK, or an unresolved `unknown-family(0)`, all seen for
    real on the validation box -- e.g. nscd's /var/run/nscd/socket showing
    up constantly as connect()'s target for ordinary libc name resolution).
    None of those are network peers this project's graph cares about.
    """
    if "type=SOCKADDR" not in line:
        return None
    m = _SADDR_INET_RE.search(line)
    if not m:
        return None
    family, addr, port = m.group(1), m.group(2), int(m.group(3))
    return {"family": family, "addr": addr, "port": port}


def build_record(syscall_info: dict, sockaddr_info: dict, host_ip: str) -> Optional[dict]:
    """Combine a correlated (SYSCALL, SOCKADDR) pair plus the shipper-
    supplied host_ip into a raw record for normalize(..., "auditd").

    Returns None for syscalls this module doesn't turn into an edge (see
    EDGE_SYSCALLS) and for failed syscalls (see module docstring).
    """
    syscall = syscall_info["syscall"]
    if syscall not in EDGE_SYSCALLS:
        return None
    if not syscall_info["success"]:
        return None
    if sockaddr_info["addr"] in _UNSPECIFIED_ADDRS:
        return None

    if syscall == "connect":
        return {
            "src_ip": host_ip,
            "src_port": None,
            "dst_ip": sockaddr_info["addr"],
            "dst_port": sockaddr_info["port"],
            "protocol": "tcp",
            "action": "observed",
            "source_sensor": "auditd",
        }

    # accept / accept4
    return {
        "src_ip": sockaddr_info["addr"],
        "src_port": sockaddr_info["port"],
        "dst_ip": host_ip,
        "dst_port": None,
        "protocol": "tcp",
        "action": "observed",
        "source_sensor": "auditd",
    }
