from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional

from .normalized_schema import NormalizedRecord

_CONTEXT_COLUMN_HINTS = {
    "protocol",
    "proto",
    "service",
    "state",
    "dst port",
    "destination port",
    "src port",
    "source port",
}

_FLOW_COLUMN_HINTS = (
    "flow duration",
    "total fwd",
    "total bwd",
    "packet length",
    "fwd packet",
    "bwd packet",
    "iat",
    "rate",
)

_API_FLOW_MARKERS = frozenset(
    {
        "flow_duration",
        "duration_ms",
        "packets",
        "bytes_out",
        "bytes_in",
        "dst_port",
        "src_port",
        "dst_ip",
        "src_ip",
        "spkts",
        "dpkts",
        "dur",
        "sbytes",
        "dbytes",
        "rate",
        "tot_pkts",
        "tot_bytes",
    }
)


def _is_flow_row(record: Mapping[str, Any]) -> bool:
    lowered = {str(k).strip().lower() for k in record.keys()}
    if len(lowered & _API_FLOW_MARKERS) >= 2:
        return True
    return any(any(hint in col for hint in _FLOW_COLUMN_HINTS) for col in lowered)


def _coerce_number(value: Any) -> Optional[float]:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _indicator_for_flow(record: Mapping[str, Any]) -> str:
    for key in ("Flow ID", "flow_id", "id", "indicator"):
        if key in record and record[key] not in (None, ""):
            return str(record[key])

    parts: List[str] = []
    for key in ("Src IP", "Dst IP", "Dst Port", "Protocol"):
        val = record.get(key) or record.get(key.lower().replace(" ", "_"))
        if val not in (None, ""):
            parts.append(str(val))
    return "flow:" + "-".join(parts) if parts else "flow:unknown"


def normalize_input(
    raw: Mapping[str, Any],
    *,
    source: Optional[str] = None,
) -> NormalizedRecord:
    raw_dict: Dict[str, Any] = dict(raw)

    if (
        "network_features" in raw_dict or "context_features" in raw_dict
    ) and isinstance(raw_dict.get("network_features", {}), dict):
        return NormalizedRecord(
            source=str(raw_dict.get("source") or source or "unknown"),
            ioc_type=str(raw_dict.get("ioc_type") or "flow"),
            indicator=str(raw_dict.get("indicator") or ""),
            timestamp=str(raw_dict.get("timestamp") or _now_iso()),
            network_features=dict(raw_dict.get("network_features") or {}),
            context_features=dict(raw_dict.get("context_features") or {}),
            enrichment=dict(raw_dict.get("enrichment") or {}),
            raw=raw_dict,
        )

    if "indicator" in raw_dict and not _is_flow_row(raw_dict):
        return NormalizedRecord(
            source=str(raw_dict.get("source_name") or source or "intel_feed"),
            ioc_type=str(raw_dict.get("ioc_type") or "ip").lower(),
            indicator=str(raw_dict.get("indicator", "")),
            timestamp=str(raw_dict.get("first_seen") or _now_iso()),
            network_features={},
            context_features={
                k: v
                for k, v in raw_dict.items()
                if k not in {"indicator", "ioc_type", "source_name", "first_seen"}
            },
            enrichment={},
            raw=raw_dict,
        )

    net: Dict[str, Any] = {}
    ctx: Dict[str, Any] = {}

    for key, value in raw_dict.items():
        key_str = str(key).strip()
        key_low = key_str.lower()
        if key_low in _CONTEXT_COLUMN_HINTS:
            ctx[key_str] = value
            continue
        coerced = _coerce_number(value)
        if coerced is not None:
            net[key_str] = coerced
        else:
            ctx[key_str] = value

    return NormalizedRecord(
        source=str(source or raw_dict.get("source") or "flow_csv"),
        ioc_type="flow",
        indicator=_indicator_for_flow(raw_dict),
        timestamp=str(raw_dict.get("timestamp") or _now_iso()),
        network_features=net,
        context_features=ctx,
        enrichment={},
        raw=raw_dict,
    )


def normalize_batch(
    raw_batch: Iterable[Mapping[str, Any]],
    *,
    source: Optional[str] = None,
) -> List[NormalizedRecord]:
    return [normalize_input(r, source=source) for r in raw_batch]
