import asyncio
import logging
import time

from ..graph_state import GraphState
from ..normalizer import normalize
from .pfsense_parser import parse_filterlog_line

logger = logging.getLogger("pfsense_syslog")


class _SyslogProtocol(asyncio.DatagramProtocol):
    def __init__(self, graph_state: GraphState):
        self.graph_state = graph_state

    def datagram_received(self, data: bytes, addr):
        line = data.decode("utf-8", errors="replace").strip()
        raw = parse_filterlog_line(line)
        if raw is None:
            # Loud on purpose: a field-order mismatch against a real
            # pfSense box should be obvious immediately, not swallowed.
            logger.warning("unparsed pfsense syslog line from %s: %r", addr, line)
            return
        raw["timestamp"] = time.time()
        rec = normalize(raw, "pfsense")
        asyncio.ensure_future(self.graph_state.add_record(rec))


async def run_pfsense_listener(graph_state: GraphState, host: str = "0.0.0.0", port: int = 5140):
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _SyslogProtocol(graph_state),
        local_addr=(host, port),
    )
    logger.info("pfsense syslog listener on %s:%s (UDP)", host, port)
    try:
        await asyncio.Future()  # run until cancelled
    finally:
        transport.close()
