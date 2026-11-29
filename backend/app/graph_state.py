import asyncio
import time
from typing import Iterable

from .known_hosts import load_known_hosts
from .schemas import NormalizedRecord


class GraphState:
    """In-memory, continuously-decaying view of who is talking to whom.

    Nodes and edges are derived purely from observed records - there is no
    pre-defined topology. Anything not seen within `ttl_seconds` is pruned.
    """

    def __init__(self, ttl_seconds: float = 30.0, local_ips: Iterable[str] = ()):
        self.ttl_seconds = ttl_seconds
        self.local_ips = set(local_ips)
        self.nodes: dict[str, dict] = {}
        self.edges: dict[tuple[str, str], dict] = {}
        self._lock = asyncio.Lock()

    def _touch_node(self, ip: str, now: float) -> None:
        node = self.nodes.setdefault(
            ip,
            {"id": ip, "first_seen": now, "is_self": ip in self.local_ips},
        )
        node["last_seen"] = now

    async def add_record(self, rec: NormalizedRecord) -> None:
        async with self._lock:
            self._touch_node(rec.src_ip, rec.timestamp)
            self._touch_node(rec.dst_ip, rec.timestamp)

            key = (rec.src_ip, rec.dst_ip)
            edge = self.edges.setdefault(
                key,
                {
                    "src": rec.src_ip,
                    "dst": rec.dst_ip,
                    "count": 0,
                    "protocols": set(),
                    "actions": set(),
                    "ports": set(),
                },
            )
            edge["count"] += 1
            edge["last_seen"] = rec.timestamp
            edge["protocols"].add(rec.protocol)
            edge["actions"].add(rec.action)
            if rec.dst_port:
                edge["ports"].add(rec.dst_port)

    async def prune(self) -> None:
        async with self._lock:
            now = time.time()
            dead_edges = [
                k for k, e in self.edges.items() if now - e["last_seen"] > self.ttl_seconds
            ]
            for k in dead_edges:
                del self.edges[k]

            active_ips = set()
            for e in self.edges.values():
                active_ips.add(e["src"])
                active_ips.add(e["dst"])

            dead_nodes = [
                ip
                for ip, n in self.nodes.items()
                if now - n["last_seen"] > self.ttl_seconds and ip not in active_ips
            ]
            for ip in dead_nodes:
                del self.nodes[ip]

    async def snapshot(self) -> dict:
        async with self._lock:
            known_hosts = load_known_hosts()
            nodes = [
                {**n, "known": n["id"] in known_hosts} for n in self.nodes.values()
            ]
            links = [
                {
                    "source": e["src"],
                    "target": e["dst"],
                    "count": e["count"],
                    "protocols": sorted(e["protocols"]),
                    "actions": sorted(e["actions"]),
                    "ports": sorted(e["ports"])[:10],
                    "last_seen": e["last_seen"],
                }
                for e in self.edges.values()
            ]
            return {"nodes": nodes, "links": links}
