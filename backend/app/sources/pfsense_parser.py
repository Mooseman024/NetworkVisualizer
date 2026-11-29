import re
from typing import Optional

# pfSense sends filterlog as BSD/RFC5424 syslog with a CSV payload after
# "filterlog[pid]:". Documented field order (rule, sub-rule, anchor,
# tracker, interface, reason, action, direction, ip version, then
# protocol-specific fields) - Netgate's own docs are known to have
# inaccuracies here, especially for IPv6, so this should be validated
# against a real captured line once pfSense is actually pointed at us.
_FILTERLOG_RE = re.compile(r"filterlog\[\d*\]:\s*(.*)")

_ACTION_MAP = {"pass": "allow", "block": "deny", "rdr": "redirect"}

# UDP-only IPv6 layout confirmed against real captured mDNS/LLMNR lines from
# a live pfSense box, e.g.:
#   6,,,1000000105,vtnet1,match,block,in,6,0x00,0xd2f3e,1,UDP,17,47,
#   fe80::...,ff02::fb,5353,5353,47
# class(9),flow-label(10),hop-limit(11) check out (hop-limit 1 matches the
# RFC-mandated single-hop scope of link-local multicast, confirming the
# offsets aren't coincidental), then the protocol text/numeric pair at
# (12,13) - in the opposite order from IPv4's (numeric then text), which
# matches the community reports of this part of the format being
# inconsistent, hence checking both positions below rather than trusting
# one. TCP/other IPv6 protocols have no real captured sample yet and are
# intentionally still unparsed rather than guessed.
_IPV6_KNOWN_PROTOS = {"udp"}


def _parse_ipv6_filterlog(fields: list[str], action: str, direction: str) -> Optional[dict]:
    if len(fields) < 19:
        return None

    proto_a, proto_b = fields[12].strip().lower(), fields[13].strip().lower()
    if proto_a in _IPV6_KNOWN_PROTOS:
        protocol = proto_a
    elif proto_b in _IPV6_KNOWN_PROTOS:
        protocol = proto_b
    else:
        return None

    src_ip, dst_ip = fields[15], fields[16]
    if not src_ip or not dst_ip:
        return None

    try:
        src_port = int(fields[17])
        dst_port = int(fields[18])
    except (IndexError, ValueError):
        return None

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "action": _ACTION_MAP.get(action, action),
        "source_sensor": f"pfsense:{direction}",
    }


def parse_filterlog_line(line: str) -> Optional[dict]:
    m = _FILTERLOG_RE.search(line)
    if not m:
        return None

    fields = m.group(1).split(",")
    if len(fields) < 9:
        return None

    action = fields[6]
    direction = fields[7]
    ip_version = fields[8]

    if ip_version == "6":
        return _parse_ipv6_filterlog(fields, action, direction)

    if ip_version != "4":
        return None

    if len(fields) < 18:
        return None

    protocol = fields[16].strip().lower()
    rest = fields[17:]  # rest[0]=length, rest[1]=src_ip, rest[2]=dst_ip, ...

    if protocol in ("tcp", "udp") and len(rest) >= 5:
        src_ip, dst_ip = rest[1], rest[2]
        try:
            src_port = int(rest[3])
            dst_port = int(rest[4])
        except ValueError:
            return None
    elif len(rest) >= 3:
        src_ip, dst_ip = rest[1], rest[2]
        src_port = None
        dst_port = None
    else:
        return None

    if not src_ip or not dst_ip:
        return None

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "action": _ACTION_MAP.get(action, action),
        "source_sensor": f"pfsense:{direction}",
    }
