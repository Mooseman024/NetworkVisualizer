import time

from .schemas import NormalizedRecord


def normalize_generic(raw: dict) -> NormalizedRecord:
    return NormalizedRecord(
        timestamp=raw.get("timestamp", time.time()),
        src_ip=raw["src_ip"],
        src_port=raw.get("src_port"),
        dst_ip=raw["dst_ip"],
        dst_port=raw.get("dst_port"),
        protocol=raw.get("protocol", "tcp"),
        action=raw.get("action", "unknown"),
        source_sensor=raw.get("source_sensor", "generic"),
    )


def normalize_pfsense(raw: dict) -> NormalizedRecord:
    return NormalizedRecord(
        timestamp=raw.get("timestamp", time.time()),
        src_ip=raw["src_ip"],
        src_port=raw.get("src_port"),
        dst_ip=raw["dst_ip"],
        dst_port=raw.get("dst_port"),
        protocol=raw.get("protocol", "tcp"),
        action=raw.get("action", "unknown"),
        source_sensor=raw.get("source_sensor", "pfsense"),
    )


def normalize_auditd(raw: dict) -> NormalizedRecord:
    return NormalizedRecord(
        timestamp=raw.get("timestamp", time.time()),
        src_ip=raw["src_ip"],
        src_port=raw.get("src_port"),
        dst_ip=raw["dst_ip"],
        dst_port=raw.get("dst_port"),
        protocol=raw.get("protocol", "tcp"),
        # auditd has no allow/deny concept the way a firewall does -- a
        # successful connect()/accept() is just an observed syscall, not a
        # policy decision -- so this deliberately doesn't reuse pfSense's
        # allow/deny vocabulary. See auditd_parser.build_record.
        action=raw.get("action", "observed"),
        source_sensor=raw.get("source_sensor", "auditd"),
    )


def normalize_winlog(raw: dict) -> NormalizedRecord:
    return NormalizedRecord(
        timestamp=raw.get("timestamp", time.time()),
        src_ip=raw["src_ip"],
        src_port=raw.get("src_port"),
        dst_ip=raw["dst_ip"],
        dst_port=raw.get("dst_port"),
        protocol=raw.get("protocol", "tcp"),
        action=raw.get("action", "unknown"),
        source_sensor=raw.get("source_sensor", "winlog"),
    )


# source_type -> normalizer function.
NORMALIZERS = {
    "generic": normalize_generic,
    "pfsense": normalize_pfsense,
    "auditd": normalize_auditd,
    "winlog": normalize_winlog,
}


def normalize(raw: dict, source_type: str = "generic") -> NormalizedRecord:
    try:
        fn = NORMALIZERS[source_type]
    except KeyError:
        raise ValueError(f"unknown source_type: {source_type}")
    return fn(raw)
