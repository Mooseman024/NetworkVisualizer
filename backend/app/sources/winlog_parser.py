import json
from typing import Optional

# Targets JSON-per-line shipped by NXLog/Winlogbeat over TCP: Windows
# Security 5156 ("permitted") / 5157 ("blocked") from the Windows Filtering
# Platform, keyed off the native EventData field names NXLog's json
# formatters emit, plus Sysmon Event ID 3 ("Network connection") as a
# fallback for hosts without WFP auditing enabled. Not yet validated against
# a real shipper's output - field names are taken from Microsoft's published
# schemas, not a captured sample.
#
# Still unvalidated as of the pass that confirmed SSH is closed on all four
# lab Windows hosts and WinRM (5985) is open but Kerberos-only (no Basic/
# NTLM) - getting a real sample would mean authenticating straight to the
# domain controller with a shared lab credential, which risks an AD lockout
# for a one-time check, so that was deliberately not attempted. See
# docs/winlog_setup.md for the full writeup, exactly what was and wasn't
# checked, and a concrete NXLog config to point at this listener once
# someone has console/RDP access to confirm the field shapes for real.

# WFP has no textual action field like pf's pass/block - the event ID
# itself is the allow/deny signal, so the mapping is keyed on EventID
# rather than on a field value (contrast pfsense_parser's _ACTION_MAP).
_WFP_ACTION_MAP = {5156: "allow", 5157: "deny"}

_IP_PROTO_MAP = {1: "icmp", 6: "tcp", 17: "udp"}


def parse_winlog_json(line: str) -> Optional[dict]:
    line = line.strip()
    if not line:
        return None
    try:
        evt = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(evt, dict):
        return None

    try:
        event_id = int(evt.get("EventID"))
    except (TypeError, ValueError):
        return None

    if event_id in _WFP_ACTION_MAP:
        return _parse_wfp(evt, event_id)
    if event_id == 3:
        return _parse_sysmon_netconn(evt)
    return None


def _parse_wfp(evt: dict, event_id: int) -> Optional[dict]:
    src_ip = evt.get("SourceAddress")
    dst_ip = evt.get("DestAddress")
    if not src_ip or not dst_ip:
        return None

    try:
        proto_num = int(evt.get("Protocol"))
    except (TypeError, ValueError):
        return None
    protocol = _IP_PROTO_MAP.get(proto_num, str(proto_num))

    if protocol in ("tcp", "udp"):
        try:
            src_port = int(evt.get("SourcePort"))
            dst_port = int(evt.get("DestPort"))
        except (TypeError, ValueError):
            return None
    else:
        src_port = None
        dst_port = None

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "action": _WFP_ACTION_MAP[event_id],
        "source_sensor": f"winlog:{event_id}",
    }


def _parse_sysmon_netconn(evt: dict) -> Optional[dict]:
    src_ip = evt.get("SourceIp")
    dst_ip = evt.get("DestinationIp")
    protocol = str(evt.get("Protocol", "")).strip().lower()
    # Sysmon's Protocol field for event ID 3 is documented as tcp/udp only -
    # anything else means the schema assumption was wrong, skip loudly.
    if not src_ip or not dst_ip or protocol not in ("tcp", "udp"):
        return None

    try:
        src_port = int(evt.get("SourcePort"))
        dst_port = int(evt.get("DestinationPort"))
    except (TypeError, ValueError):
        return None

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        # Sysmon only logs connections that actually occurred - there's no
        # blocked counterpart to pair with, unlike WFP's 5156/5157 split.
        "action": "allow",
        "source_sensor": "winlog:sysmon3",
    }
