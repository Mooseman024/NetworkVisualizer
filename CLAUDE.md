# Network Visualizer

Live 3D map of active network connections and their direction, built for
use against a CCDC-style environment: a pfSense firewall plus mixed
Linux/Windows hosts, with a single central collector hosting the web view
for the whole team to watch.

## Status

- **`main`**: stage 1 (local connection graph, normalizer pipeline, 3D
  frontend), stage 2 (pfSense `filterlog` ingestion), and stage 3b
  (Linux `auditd` intra-VLAN visibility) merged and stable.
  Stage 2 has been **validated against a real pfSense box**, not just
  docs: remote syslog delivery, IPv4 field-order parsing, and IPv6 (UDP
  only - mDNS/LLMNR) parsing were all confirmed end-to-end with live
  captured traffic through to the graph API. IPv6 TCP (and any other
  non-UDP IPv6 protocol) is still intentionally unparsed - no real
  captured sample exists for it yet, so it's left alone rather than
  guessed at.
  Stage 3b (an `auditd` normalizer + listener covering
  `connect`/`accept`/`accept4`, fed by `scripts/auditd_shipper.py`) has
  likewise been **validated against a real box** (the collector itself,
  Minecraft/10.10.2.30, Ubuntu 24.04) - real traffic was generated,
  captured via `auditctl`/raw `audit.log`, and fed through the actual
  parser + listener end to end into the graph API, confirmed holding
  clean over a sustained live window. Three real issues were caught this
  way, the same way pfSense's IPv6 field order was: modern glibc's
  `socket.accept()` calls the `accept4` syscall, not `accept`, so a rule
  watching only `connect,accept,bind` misses every real inbound
  connection; `bind()` has no peer to pair into a src/dst edge under this
  project's edge-only graph model, so it's intentionally non-edge-forming
  even though the rule still watches it; and `sshd`'s own re-exec'd child
  process periodically calls `connect()` with the wildcard any-address
  (`0.0.0.0`/`::`) and port 22 as an internal self-referential operation,
  which would otherwise show up as phantom graph nodes - now filtered.
  See `backend/app/sources/auditd_parser.py`'s module docstring for the
  full writeup, including the gaps found and left unguessed (no local
  src port/IP for `connect()`, no local dst port for `accept()`/
  `accept4()`, `protocol` assumed `"tcp"`).
- **`winlog-ingestion`** (local branch, not pushed): stage 3a, a `winlog`
  normalizer + listener for Windows Security 5156/5157 (Windows Filtering
  Platform permit/block) and Sysmon Event ID 3, following the same
  parser/listener/normalizer pattern as the pfSense stage. **Not yet
  validated against a real box** - built against Microsoft's documented
  event schemas only; no real NXLog/Winlogbeat output has been captured,
  so field names/casing are unconfirmed. Reachability to the four real
  Windows hosts (DC/CA/WebServer/WS01) was checked: SSH is closed on all
  four, WinRM (5985) is open on all four but enforces Kerberos-only auth
  (a domain GPO) with no Basic/NTLM fallback - getting a real sample that
  way means authenticating straight to the DC's KDC with the one password
  shared by the whole lab, a blast-radius/lockout-risk decision left for
  explicit human sign-off rather than attempted unilaterally. Needs that
  decision, or some other path to a real box, before this moves off its
  branch - same bar stages 2 and 3b already cleared.

Repo: https://github.com/Mooseman024/NetworkVisualizer (public).

## Architecture

- `backend/app/schemas.py` - the one record shape every data source
  normalizes into: `{timestamp, src_ip, src_port, dst_ip, dst_port,
  protocol, action, source_sensor}`.
- `backend/app/normalizer.py` - `source_type -> NormalizedRecord`
  dispatch. `"generic"` and `"pfsense"` exist on `main`; `"winlog"` exists
  on `main` too, alongside `"generic"` and `"pfsense"`; `"winlog"` exists
  only on the unmerged `winlog-ingestion` branch.
- `backend/app/graph_state.py` - nodes/edges built purely from observed
  records (no pre-defined topology), pruned by TTL so the graph reflects
  current activity.
- `backend/app/sources/` - data sources: `local_poller.py` (psutil,
  per-process iteration to avoid needing root), `pfsense_parser.py` +
  `pfsense_syslog.py` (UDP syslog listener on :5140, `NV_PFSENSE_SYSLOG_PORT`
  to override), `auditd_parser.py` + `auditd_listener.py` (TCP listener on
  :5142, `NV_AUDITD_PORT` to override) paired with `scripts/auditd_shipper.py`
  (a stdlib-only tailer that runs on each monitored Linux host, not the
  collector, and ships `/var/log/audit/audit.log` lines to the listener),
  and on the unmerged `winlog-ingestion` branch: `winlog_parser.py` +
  `winlog_listener.py` (TCP listener on :5141, `NV_WINLOG_LISTENER_PORT`
  to override).
- `frontend/index.html` - single-page 3D view (`3d-force-graph`/three.js),
  WebSocket-fed. No build step, no framework - keep it that way unless a
  real need shows up.

## Key decisions (so they don't get re-litigated)

- **pfSense `filterlog` over Suricata-on-pfSense**: filterlog is already
  generated by `pf` at zero extra cost; Suricata needs real RAM/CPU
  headroom (~4GB+ cited as a practical minimum) the competition firewall
  (4-8GB total) may not comfortably spare, and its richer app-layer/IDS
  data is better suited to a future threat-detection feature than to this
  core visualization goal.
- **Per-process `psutil` iteration over global `net_connections()`**: the
  global call needs root on macOS/Linux; iterating `process_iter()` and
  calling `.net_connections()` per-process works without root for the
  current user's own connections, which is enough for the local-poller
  stand-in data source.
- **Nodes auto-pin after a short settle window** (not just via the Freeze
  button): the simulation recomputing forces for every node forever caused
  the whole graph to perpetually jostle as ephemeral connections churned.
  A node that holds a stable position for 1.5s gets pinned automatically.
- **`distanceMax` on the charge force, not a position clamp**: an earlier
  manual position-clamp workaround only corrected once per broadcast while
  the physics ran continuously between corrections, so it didn't actually
  bound drift. Capping the repulsion force's range directly in the physics
  engine does.
- **Link colors follow Monopticon's scheme** (teal/purple/yellow/red for
  IPv4/IPv6/ARP/unknown), adopted after researching that prior project -
  not allow/deny, since we don't have firewall action data wired into
  frontend color yet.
- **auditd shipper: a local tailer over TCP, not `audisp-syslog`**: the
  audisp plugin is a second pipeline on top of auditd's own file logging
  (separately configured, its own drop-under-load risk) and still emits
  one line per audit record, so the multi-line correlation problem doesn't
  go away - it just adds a syslog header to strip. A small stdlib-only
  Python tailer needs nothing installed beyond auditd itself. TCP (like
  winlog, unlike pfSense's UDP) because a `connect`/`accept`/`accept4`
  network event here is two correlated lines (`SYSCALL` + `SOCKADDR`), and
  losing either one over UDP silently breaks the whole event, unlike
  pfSense's one-line-per-datagram `filterlog`.
- **auditd correlation: pair `SYSCALL`+`SOCKADDR` by the shared
  `audit(timestamp:serial)` key directly, not via `type=EOE`**: EOE is the
  textbook way to know an auditd event's lines are all in, but the real
  validation box produced zero `EOE` records in its entire log. This
  project's schema only ever needs the `SYSCALL` and `SOCKADDR` lines for
  a given key anyway (not `CWD`/`PATH`/`PROCTITLE`/etc.), so waiting for
  EOE was never actually necessary - pairing those two record types
  directly is simpler and doesn't depend on a record type that may not
  exist on a given install.
- **Debugging approach**: when a rendering/visual bug is hard to reason
  about blindly, drive a real headless browser (Playwright, via
  `channel="chrome"` against the already-installed Chrome.app - avoids a
  separate browser download) against the running server rather than
  guessing from source alone. This caught that a reported bug was actually
  stale browser cache, not a code issue.

## Running it

```bash
cd backend
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
./venv/bin/uvicorn app.main:app --port 8000
```

Open http://localhost:8000. See `README.md` for endpoints and the pfSense
remote-syslog setup.

## Conventions

- Experimental/unvalidated work (anything needing real infra to confirm,
  like the pfSense parser) goes on its own branch and stays off `main`
  until confirmed working on real hardware - don't merge speculatively.
- Commit messages explain *why*, especially for anything that reverses or
  replaces an earlier approach (e.g. the distanceMax fix replacing the
  clamp hack) - this file plus memory cover the long-lived version of that
  reasoning, but commits should still be self-contained.
