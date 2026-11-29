import asyncio
import socket
import time

import psutil

from ..graph_state import GraphState
from ..schemas import NormalizedRecord


async def run_local_poller(graph_state: GraphState, interval: float = 2.0) -> None:
    """Stage-1 data source: this machine's own active connections.

    Stands in for the pfSense / per-host log shippers that get added in a
    later stage, so the normalization + graph pipeline can be proven end to
    end before any external log source exists.
    """
    while True:
        now = time.time()
        # Global net_connections() needs root on macOS/Linux; per-process
        # calls don't, for the processes this user owns, which is enough
        # for a stage-1 proof of the pipeline.
        for proc in psutil.process_iter():
            try:
                conns = proc.net_connections(kind="inet")
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
                continue

            for c in conns:
                if not c.laddr or not c.raddr:
                    continue
                proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
                rec = NormalizedRecord(
                    timestamp=now,
                    src_ip=c.laddr.ip,
                    src_port=c.laddr.port,
                    dst_ip=c.raddr.ip,
                    dst_port=c.raddr.port,
                    protocol=proto,
                    action=(c.status or "unknown").lower(),
                    source_sensor="local_poller",
                )
                await graph_state.add_record(rec)

        await asyncio.sleep(interval)
