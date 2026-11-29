import asyncio
import logging
import time

from ..graph_state import GraphState
from ..normalizer import normalize
from .winlog_parser import parse_winlog_json

logger = logging.getLogger("winlog_listener")


async def _handle_connection(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, graph_state: GraphState
):
    addr = writer.get_extra_info("peername")
    try:
        while True:
            raw_line = await reader.readline()
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            raw = parse_winlog_json(line)
            if raw is None:
                # Loud on purpose, same rationale as pfsense_syslog: a schema
                # mismatch against a real NXLog/Winlogbeat shipper should be
                # obvious immediately, not swallowed. Unlike the UDP pfSense
                # listener, one bad line doesn't drop the rest of this
                # persistent connection.
                logger.warning("unparsed winlog line from %s: %r", addr, line)
                continue
            raw["timestamp"] = time.time()
            rec = normalize(raw, "winlog")
            asyncio.ensure_future(graph_state.add_record(rec))
    finally:
        writer.close()


async def run_winlog_listener(graph_state: GraphState, host: str = "0.0.0.0", port: int = 5141):
    server = await asyncio.start_server(
        lambda r, w: _handle_connection(r, w, graph_state), host, port
    )
    logger.info("winlog listener on %s:%s (TCP)", host, port)
    async with server:
        await server.serve_forever()
