# Network Visualizer

Live 3D map of active network connections and their direction, built for
eventual use against a CCDC-style environment (pfSense + mixed Linux/Windows
hosts), feeding a single central collector that hosts the web view.

## Architecture

- **`backend/app/schemas.py`** - the one record shape every data source gets
  turned into: `{timestamp, src_ip, src_port, dst_ip, dst_port, protocol,
  action, source_sensor}`.
- **`backend/app/normalizer.py`** - converts a raw record from a given
  `source_type` into a `NormalizedRecord`. `"generic"` and `"pfsense"` exist
  today; a `"winlog"` normalizer gets added here in a later stage without
  touching anything else.
- **`backend/app/graph_state.py`** - keeps nodes/edges built purely from
  observed records (no pre-defined topology) and prunes anything not seen
  within the TTL, so the graph reflects current activity.
- **`backend/app/sources/local_poller.py`** - stage-1 stand-in data source:
  polls this machine's own active connections via `psutil` every 2s.
- **`backend/app/sources/pfsense_parser.py`** / **`pfsense_syslog.py`** -
  stage-2 data source: a UDP syslog listener (default port 5140) that
  parses pfSense's `filterlog` CSV format into a normalized record, giving
  real cross-segment traffic with firewall pass/block direction. Chosen
  over running Suricata on pfSense itself: `filterlog` is already generated
  by `pf` with zero extra software or resource cost on the firewall, and it
  already has everything the visualizer needs (src/dst, protocol, action,
  direction). Note: pfSense's own docs for the exact field order have known
  inaccuracies (particularly IPv6, which isn't parsed yet) - validate
  against a real captured line from your pfSense box; unparsed lines are
  logged loudly rather than silently dropped.
- **`backend/app/sources/auditd_parser.py`** / **`auditd_listener.py`**
  (branch `auditd-ingestion`) - the Linux half of intra-VLAN visibility: a
  TCP listener (default port 5142, `NV_AUDITD_PORT` to override) that
  correlates `type=SYSCALL`/`type=SOCKADDR` auditd lines sharing the same
  `audit(timestamp:serial)` key into connect/accept/accept4 network
  events. Paired with `scripts/auditd_shipper.py`, which runs on each
  monitored Linux host (not the collector), tails
  `/var/log/audit/audit.log`, and ships lines to the listener wrapped in a
  small JSON envelope that also carries the host's own IP - auditd's own
  records only ever carry one side of a connection, unlike pfSense/winlog
  events. Validated against a real Ubuntu 24.04 box; see
  `auditd_parser.py`'s module docstring for what that validation actually
  found (including that `accept4`, not `accept`, is what modern glibc
  calls) and what's still a known gap rather than a guess.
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
- `WS /ws` - pushes a full graph snapshot every 2s.
- `UDP :5140` (configurable via `NV_PFSENSE_SYSLOG_PORT`) - pfSense
  `filterlog` syslog receiver. On pfSense: Status > System Logs > Settings >
  enable "Send log messages to remote syslog server", point it at this
  collector's IP on port 5140, and make sure the "Firewall Filter" log
  facility is included.
- `TCP :5142` (configurable via `NV_AUDITD_PORT`, branch `auditd-ingestion`)
  - auditd shipper receiver. On each monitored Linux host: install
  `auditd`, add
  `auditctl -a always,exit -F arch=b64 -S connect,accept,bind -k network_connect`
  and `auditctl -a always,exit -F arch=b64 -S accept4 -k network_connect`
  (both rules - see `auditd_parser.py` for why `accept4` has to be
  separate), confirm `log_format = ENRICHED` in `/etc/audit/auditd.conf`
  (Ubuntu's default), then run
  `python3 scripts/auditd_shipper.py --collector-host <this box's IP>`
  as root (needs read access to `/var/log/audit/audit.log`).

## Next stages

1. ~~pfSense remote syslog (`filterlog`) -> a `pfsense` normalizer -> real
   cross-segment traffic with firewall pass/block direction.~~ Done -
   validated against a real pfSense box.
2. Per-host log shippers for intra-VLAN visibility pfSense can't see:
   ~~a small agent or auditd for Linux~~ done on branch `auditd-ingestion`,
   validated against a real box. Winlogbeat/NXLog for Windows Security
   5156 or Sysmon exists on branch `winlog-ingestion` but still needs
   validation against a real Windows host.
