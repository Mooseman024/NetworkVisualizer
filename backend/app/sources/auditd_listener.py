import asyncio
import json
import logging
import time

from ..graph_state import GraphState
from ..normalizer import normalize
from .auditd_parser import EDGE_SYSCALLS, audit_key, build_record, parse_sockaddr_line, parse_syscall_line

logger = logging.getLogger("auditd_listener")

# How long a half-matched audit() key is kept waiting for its other half
# before being dropped. In every real captured sample the SYSCALL line for
# an event arrived immediately before its SOCKADDR line, so pairing is
# normally near-instant; this just bounds memory if a SOCKADDR never shows
# up (e.g. the shipper dropped a line) rather than leaking forever.
_PENDING_TTL_SECONDS = 30.0
_PENDING_GC_THRESHOLD = 256


class _PendingEvent:
    __slots__ = ("syscall_info", "sockaddr_info", "seen_at")

    def __init__(self) -> None:
        self.syscall_info: dict | None = None
        self.sockaddr_info: dict | None = None
        self.seen_at = time.time()


def _gc_pending(pending: dict[str, _PendingEvent], now: float) -> None:
    if len(pending) <= _PENDING_GC_THRESHOLD:
        return
    stale = [k for k, p in pending.items() if now - p.seen_at > _PENDING_TTL_SECONDS]
    for k in stale:
        del pending[k]


async def _handle_connection(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, graph_state: GraphState
):
    addr = writer.get_extra_info("peername")
    # One auditd_shipper.py process per monitored host talks over one
    # connection, so a single `pending` correlation buffer per connection
    # is enough -- no cross-host key collisions to worry about.
    pending: dict[str, _PendingEvent] = {}

    try:
        while True:
            raw_line = await reader.readline()
            if not raw_line:
                break
            text = raw_line.decode("utf-8", errors="replace").strip()
            if not text:
                continue

            # The shipper wraps each raw audit.log line in a small JSON
            # envelope carrying the host's own IP, because unlike winlog's
            # WFP/Sysmon events, auditd's connect()/accept() records only
            # ever carry ONE side of the connection (see auditd_parser.py)
            # -- there is no field in the raw audit line itself to fill in
            # the other side, and this box's auditd.conf has
            # `name_format = NONE` (confirmed on the validation box), so
            # there's no hostname embedded either.
            try:
                envelope = json.loads(text)
            except (ValueError, TypeError):
                logger.warning("unparsed auditd envelope from %s: %r", addr, text)
                continue
            if not isinstance(envelope, dict) or "raw" not in envelope or "host_ip" not in envelope:
                logger.warning("unparsed auditd envelope from %s: %r", addr, text)
                continue

            host_ip = envelope["host_ip"]
            line = envelope["raw"]

            key = audit_key(line)
            if key is None:
                # Not an auditd record line at all -- nothing to correlate.
                # Not logged: a shipper restart, blank line, etc. shouldn't
                # be loud the way a real format mismatch should.
                continue

            now = time.time()
            _gc_pending(pending, now)

            syscall_info = parse_syscall_line(line)
            sockaddr_info = None if syscall_info is not None else parse_sockaddr_line(line)

            if syscall_info is not None:
                if syscall_info["syscall"] not in EDGE_SYSCALLS:
                    # bind(), or any other syscall a rule might pass
                    # through -- expected, not a parse failure. See
                    # auditd_parser.EDGE_SYSCALLS for why bind() has no
                    # peer to pair with under this project's edge-only
                    # graph model.
                    continue
                entry = pending.setdefault(key, _PendingEvent())
                entry.syscall_info = syscall_info
                entry.seen_at = now
            elif sockaddr_info is not None:
                entry = pending.setdefault(key, _PendingEvent())
                entry.sockaddr_info = sockaddr_info
                entry.seen_at = now
            else:
                # CWD/PATH/PROCTITLE/CRED_*/USER_*/etc -- the bulk of
                # auditd's output by line count for any one event, and of
                # no interest to this schema. Deliberately not logged:
                # logging each would be far louder than the actual network
                # events it's trying to surface.
                continue

            entry = pending.get(key)
            if entry is None or entry.syscall_info is None or entry.sockaddr_info is None:
                continue
            del pending[key]

            raw = build_record(entry.syscall_info, entry.sockaddr_info, host_ip)
            if raw is None:
                # A watched-but-not-edge-forming syscall slipping through,
                # a failed syscall, or a non-tcp/udp SOCKADDR family --
                # build_record's own docstring covers these; all expected,
                # none worth a warning.
                continue
            raw["timestamp"] = time.time()
            rec = normalize(raw, "auditd")
            asyncio.ensure_future(graph_state.add_record(rec))
    finally:
        writer.close()


async def run_auditd_listener(graph_state: GraphState, host: str = "0.0.0.0", port: int = 5142):
    server = await asyncio.start_server(
        lambda r, w: _handle_connection(r, w, graph_state), host, port
    )
    logger.info("auditd listener on %s:%s (TCP)", host, port)
    async with server:
        await server.serve_forever()
