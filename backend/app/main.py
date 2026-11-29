import asyncio
import os
import socket
from contextlib import asynccontextmanager
from pathlib import Path

import psutil
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles

from .graph_state import GraphState
from .known_hosts import read_known_hosts_text, write_known_hosts_text
from .normalizer import normalize
from .sources.auditd_listener import run_auditd_listener
from .sources.local_poller import run_local_poller
from .sources.pfsense_syslog import run_pfsense_listener
from .sources.winlog_listener import run_winlog_listener

FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"
PFSENSE_SYSLOG_PORT = int(os.environ.get("NV_PFSENSE_SYSLOG_PORT", "5140"))
AUDITD_LISTENER_PORT = int(os.environ.get("NV_AUDITD_PORT", "5142"))
WINLOG_LISTENER_PORT = int(os.environ.get("NV_WINLOG_LISTENER_PORT", "5141"))


def get_local_ips() -> set[str]:
    ips = {"127.0.0.1"}
    try:
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family == socket.AF_INET:
                    ips.add(a.address)
    except Exception:
        pass
    return ips


graph_state = GraphState(ttl_seconds=30.0, local_ips=get_local_ips())
connected_ws: set[WebSocket] = set()


async def prune_loop():
    while True:
        await graph_state.prune()
        await asyncio.sleep(5)


async def broadcast_loop():
    while True:
        snapshot = await graph_state.snapshot()
        for ws in list(connected_ws):
            try:
                await ws.send_json(snapshot)
            except Exception:
                connected_ws.discard(ws)
        await asyncio.sleep(2)


@asynccontextmanager
async def lifespan(app: FastAPI):
    tasks = [
        asyncio.create_task(run_local_poller(graph_state)),
        asyncio.create_task(run_pfsense_listener(graph_state, port=PFSENSE_SYSLOG_PORT)),
        asyncio.create_task(run_auditd_listener(graph_state, port=AUDITD_LISTENER_PORT)),
        asyncio.create_task(run_winlog_listener(graph_state, port=WINLOG_LISTENER_PORT)),
        # asyncio.create_task(prune_loop()),  # temporarily disabled for demo, not a permanent design change
        asyncio.create_task(broadcast_loop()),
    ]
    yield
    for t in tasks:
        t.cancel()


app = FastAPI(lifespan=lifespan)


@app.get("/api/graph")
async def get_graph():
    return await graph_state.snapshot()


@app.post("/api/ingest")
async def ingest(raw: dict, source_type: str = "generic"):
    rec = normalize(raw, source_type)
    await graph_state.add_record(rec)
    return {"status": "ok"}


@app.get("/api/known_hosts")
async def get_known_hosts():
    return {"content": read_known_hosts_text()}


@app.put("/api/known_hosts")
async def put_known_hosts(body: dict):
    write_known_hosts_text(body["content"])
    return {"status": "ok"}


@app.websocket("/ws")
async def ws_endpoint(websocket: WebSocket):
    await websocket.accept()
    connected_ws.add(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        connected_ws.discard(websocket)


app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
