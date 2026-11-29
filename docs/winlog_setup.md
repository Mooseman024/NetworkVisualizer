# Winlog ingestion setup (unvalidated - read this first)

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

**Net result: reachability was validated (WinRM is there, SSH isn't), but
no real event payload was captured. The field-name assumptions below are
still unconfirmed.** If this is picked up later with real RDP/console
access to one of these boxes (or Kerberos auth is cleared with the team
first), capturing one real line of shipper output and diffing it against
`winlog_parser.py`'s field list is the next step - don't skip straight to
"looks fine," the pfSense parser's IPv6 field order looked fine against
the docs too and was wrong in a real capture.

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
