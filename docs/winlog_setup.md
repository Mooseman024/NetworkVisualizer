# Winlog ingestion setup

**Validated against a real box.** A genuine NXLog → WFP 5156 capture
from the real DC (StrawHat-DC, 10.10.2.11) was fed through the actual
`winlog_parser.py`/`winlog_listener.py` into the graph API, the same bar
the pfSense and auditd stages already cleared. Real traffic (WinRM,
Caldera, AD DNS/Kerberos/LDAP/SMB/GC to the collector) produced correct
nodes and edges with zero `unparsed winlog line` warnings - the field
names in `_parse_wfp` matched Microsoft's documented schema exactly, no
parser changes were needed (unlike the pfSense IPv6 field-order surprise).
Sysmon Event ID 3 (`_parse_sysmon_netconn`) remains unvalidated - no
Sysmon-equipped host was available this session; WFP 5156/5157 alone is
enough for this stage to work.

Two real infrastructure issues were found and fixed along the way, not
guessed at:
- **NXLog's module path can be baked in wrong by third-party packaging.**
  The Chocolatey-packaged NXLog CE 2.9.1716 MSI (used because NXLog's own
  download page gates the installer behind a sign-up form with no stable
  direct link) has `C:/msys/1.0\extension\...` hardcoded as its default
  module directory from its own build environment - unrelated to wherever
  it actually gets installed. `nxlog.exe -v` fails silently otherwise;
  explicit `Moduledir`/`LogFile`/`CacheDir`/`PidFile`/`SpoolDir` directives
  under a `define ROOT <install path>` in `nxlog.conf` override it.
- **The collector's `ufw` only ever allowed loopback-originated traffic
  on its ingestion ports.** `5142` (auditd) and `5141` (winlog) were both
  unreachable from another LAN host, not because of any pfSense rule -
  intra-VLAN traffic isn't pfSense's concern at all, which is the whole
  reason this project needs host-level listeners in the first place - but
  because the auditd-shipper validation only ever ran from the collector
  itself, so nothing had opened those ports for inbound LAN traffic
  before. `sudo ufw allow from <sender IP> to any port 5141 proto tcp`
  (scoped, not opened to the whole network) fixed it for winlog; the same
  gap exists for `5142` and should be opened the same way before any other
  real Linux host tries to ship auditd events to this collector.

`backend/app/sources/winlog_parser.py` and `winlog_listener.py` parse
Windows Security Event 5156/5157 (Windows Filtering Platform permit/block)
and Sysmon Event ID 3 ("Network connection"), shipped as newline-delimited
JSON over TCP to port 5141 (`NV_WINLOG_LISTENER_PORT` to override). This
mirrors the pfSense stage-2 pattern, but **unlike pfSense, this has not
been validated against a real shipper's output** - the field names come
entirely from Microsoft's published event schemas.

## Why it's still unvalidated

A real attempt was made to get a genuine sample (same approach that
validated the pfSense parser against a real box). Findings, against the
four lab Windows hosts (StrawHat-DC, -CA, -WebServer, -WS01):

- **SSH (22): closed on all four.** Confirmed by a direct port probe
  through the Hub - not just "assumed still closed," actually re-checked.
- **WinRM (5985): open on all four**, but the WWW-Authenticate header on
  every one of them offers only `Negotiate` and `Kerberos` - no `Basic`,
  no raw `NTLM`. That's a domain GPO enforcing Kerberos-only WinRM auth,
  which is the hardened default for a domain-joined host and is almost
  certainly intentional for this competition environment.
- Getting a real Kerberos ticket for the shared `blueteam` account would
  require tunneling to the DC's KDC (port 88) as well, standing up a local
  `krb5.conf`, and making one or more authenticated logon attempts against
  **the domain controller itself** with a password that's shared across
  every host in the lab. That combination - unknown lockout threshold,
  shared credential, authenticating straight to the DC - is a real risk of
  locking the team out of their own accounts mid-competition for a
  one-time validation check. That felt like it crossed from "a quick
  reachability check" into "a decision with real blast radius," so this
  session stopped there rather than guessing through it, the same way it
  would stop at a firewall-rule change it wasn't authorized to make.
- The Graylog box upstream (`fedora-graylog-sob`, already receiving
  Winlogbeat traffic from StrawHat-DC) was also tried, since its stored
  events might have contained a real sample without touching a Windows
  host at all. It's genuinely unreachable from this Mac right now: the
  route to its /21 exists over the VPN, but the specific host resolves to
  a cached reject route (`Destination Host Unreachable`), consistent with
  the box being down or the path to it broken independently of anything
  this session touched.

**Net result as of that point: reachability was validated (WinRM is
there, SSH isn't), but no real event payload was captured.**

## Update: Kerberos cleared, blocked on a macOS-specific client issue instead

In a later session, the user obtained a known-good domain admin
credential (`MDL\Administrator`) by logging in with it directly - a
materially different risk profile than the shared `blueteam` account
above, since (a) the user had just confirmed it works, and (b) AD's
built-in `Administrator` account is exempt from lockout policy by
default. On that basis, a real Kerberos auth attempt against the DC's KDC
(port 88, tunneled through the Hub) was made from macOS and **succeeded**
- a genuine ticket was issued for `Administrator@MDL.LOCAL`. No lockout,
no risk materialized.

What's blocking actual remote execution is a *different*, purely
client-side problem: macOS's built-in Kerberos (Heimdal, via the
`pykerberos` Python binding) completes the SPNEGO handshake with
Windows's WinRM service, but the resulting security context isn't one
Windows can actually use for impersonation. This produced a consistent,
opaque `HTTP 500` with an empty body from `pywinrm`; switching to
`pypsrp`/`pyspnego` (the actively-maintained library specifically meant
to handle this better) just hung indefinitely instead. Both symptoms are
consistent with a documented, longstanding Heimdal-vs-Windows-SSPI
interop gap, not a problem with the DC, the credential, the tunnel, or
this project's own code.

**Decision made:** rather than keep fighting macOS's Kerberos stack, the
user is moving to a Windows machine they own personally, where native
PowerShell (`Invoke-Command`/`Enter-PSSession`/`winrm`) uses Windows' own
SSPI implementation directly - no cross-platform GSSAPI library involved,
so this entire class of problem shouldn't exist there.

## Resuming on a Windows machine

1. Get that machine onto the lab network (whatever VPN/access method is
   already in use - not something this repo or CLAUDE.md documents, since
   it's the user's own setup, done outside any session).
2. Confirm you can reach the DC: `Test-NetConnection 10.10.2.11 -Port 5985`
   (WinRM) should succeed.
3. Authenticate with the `MDL\Administrator` credential (ask the user for
   the password directly - it is deliberately not written anywhere in
   this public repo) via `Invoke-Command -ComputerName StrawHat-DC.MDL.local
   -Credential (Get-Credential) -ScriptBlock { whoami }` as a first sanity
   check. Native Kerberos should negotiate automatically on a
   domain-reachable network; `-Authentication Negotiate` can be forced
   explicitly if it doesn't.
4. Once that works, follow "What to install" below to get NXLog running
   and shipping real events to the collector on port 5141.
5. Follow "What to check once a real line comes through" - **do not skip
   this step**. Fix `winlog_parser.py` against whatever the real line
   actually looks like, the same way the pfSense IPv6 field order was
   fixed against a real capture rather than trusted from docs.
6. Once validated: commit on this branch (`winlog-ingestion`), then it's
   ready for the same main-merge treatment `pfsense-ingestion-test` and
   `auditd-ingestion` already got this session - see `CLAUDE.md`'s
   Status section on `main` for exactly what that bar looks like.

## What to install: NXLog, not Winlogbeat (for this listener specifically)

The parser expects the *native* Windows EventData field names
(`SourceAddress`, `SourcePort`, `DestAddress`, `DestPort`, `Protocol` for
WFP; `SourceIp`, `SourcePort`, `DestinationIp`, `DestinationPort`,
`Protocol` for Sysmon) because that's what Microsoft's schema and
`im_msvistalog`'s default field extraction both use.

**NXLog's default behavior matches this.** `im_msvistalog` parses the
event XML and exposes each `<Data Name="X">` element as a field literally
named `X`; serializing that straight to JSON preserves the names above
with no remapping.

**Winlogbeat's default behavior does not match this.** Winlogbeat applies
ECS (Elastic Common Schema) normalization by default - `SourceAddress`
becomes `source.ip`, `DestPort` becomes `destination.port`, `Protocol`
becomes `network.transport` (and is renamed to a string differently than
this parser's numeric-or-`tcp`/`udp` expectations), etc. Pointing
Winlogbeat's raw output at this listener as-is would produce a steady
stream of `unparsed winlog line` warnings, not a working feed. If
Winlogbeat is preferred (e.g. because it's already deployed to the
Graylog pipeline on StrawHat-DC), either add a custom processor/pipeline
that re-emits the native field names, or change `winlog_parser.py` to
read the ECS names instead - don't assume one is a drop-in swap for the
other without checking a real captured line either way.

This is a documented-behavior judgment call, not something captured from
a real sample - treat the "NXLog over Winlogbeat for this listener" advice
as informed but still unvalidated, same as the rest of this file.

## NXLog config sketch

Install NXLog Community Edition on the target host, then in
`nxlog.conf` (paths are the Windows defaults):

```
<Extension json>
    Module  xm_json
</Extension>

<Input wfp_security>
    Module  im_msvistalog
    Query   <QueryList>\
              <Query Id="0">\
                <Select Path="Security">*[System[(EventID=5156 or EventID=5157)]]</Select>\
              </Query>\
            </QueryList>
</Input>

<Input sysmon_netconn>
    Module  im_msvistalog
    Query   <QueryList>\
              <Query Id="0">\
                <Select Path="Microsoft-Windows-Sysmon/Operational">*[System[(EventID=3)]]</Select>\
              </Query>\
            </QueryList>
</Input>

<Output to_collector>
    Module  om_tcp
    Host    <this collector's IP>
    Port    5141
    Exec    to_json();
</Output>

<Route security_to_collector>
    Path    wfp_security, sysmon_netconn => to_collector
</Route>
```

Adjust the Sysmon channel path if Sysmon isn't installed, or drop that
`<Input>`/route leg entirely - WFP 5156/5157 alone is enough for the
`winlog` normalizer to work, Sysmon is just the fallback for hosts without
WFP auditing enabled (`auditpol /set /subcategory:"Filtering Platform
Connection" /success:enable /failure:enable` turns that auditing on if
it's currently off - 5156/5157 won't appear at all without it).

## What to check once a real line comes through

Watch the collector's server log for `unparsed winlog line from <addr>:
<repr of the line>` - same loud-on-purpose behavior as the pfSense UDP
listener. Any line that doesn't produce a normalized record logs there
instead of being silently dropped, so a schema mismatch is obvious on
first real traffic, not discovered later. Compare the raw JSON against
the exact field list in `winlog_parser.py`'s `_parse_wfp` and
`_parse_sysmon_netconn` functions.
