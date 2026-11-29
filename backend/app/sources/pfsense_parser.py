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

    if ip_version != "4":
        # IPv6 field order is the part of pfSense's own docs reported as
        # unreliable by the community - skip rather than guess wrong.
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
