# Network Visualizer

Live 3D map of active network connections and their direction, built for
eventual use against a CCDC-style environment (pfSense + mixed Linux/Windows
hosts), feeding a single central collector that hosts the web view.

## Architecture

- **`backend/app/schemas.py`** - the one record shape every data source gets
  turned into: `{timestamp, src_ip, src_port, dst_ip, dst_port, protocol,
  action, source_sensor}`.
- **`backend/app/normalizer.py`** - converts a raw record from a given
  `source_type` into a `NormalizedRecord`. Only `"generic"` exists today;
  `"pfsense"` and `"winlog"` normalizers get added here later without
  touching anything else.
- **`backend/app/graph_state.py`** - keeps nodes/edges built purely from
  observed records (no pre-defined topology) and prunes anything not seen
  within the TTL, so the graph reflects current activity.
- **`backend/app/sources/local_poller.py`** - stage-1 stand-in data source:
  polls this machine's own active connections via `psutil` every 2s. Gets
  replaced/supplemented by pfSense syslog ingestion and per-host log
  shippers in a later stage.
- **`frontend/index.html`** - single-page 3D view (`3d-force-graph` /
  three.js) that connects over WebSocket and re-renders on every update.
  Self IPs are highlighted; directional arrows + particles show flow
  direction along each edge.

## Running it

```bash
cd backend
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
./venv/bin/uvicorn app.main:app --port 8000
```

Then open http://localhost:8000 in a browser.

## Endpoints

- `GET /api/graph` - current snapshot (nodes/links) as JSON.
- `POST /api/ingest?source_type=generic` - manually feed a record in, e.g.
  for testing before pfSense/host ingestion exists:
  ```bash
  curl -X POST "http://localhost:8000/api/ingest?source_type=generic" \
    -H "Content-Type: application/json" \
    -d '{"src_ip":"10.0.0.5","dst_ip":"10.0.0.1","dst_port":443,"protocol":"tcp","action":"allow","source_sensor":"test"}'
  ```
- `WS /ws` - pushes a full graph snapshot once per second.

## Next stages

1. pfSense remote syslog (`filterlog`) -> a `pfsense` normalizer -> real
   cross-segment traffic with firewall pass/block direction.
2. Per-host log shippers (Winlogbeat/NXLog for Windows Security 5156 or
   Sysmon; a small agent or auditd for Linux) for intra-VLAN visibility
   pfSense can't see.
