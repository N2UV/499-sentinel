from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple

INDICATOR_KEYS: Tuple[str, ...] = (
    "indicator",
    "Indicator",
    "src_ip",
    "Src IP",
    "source_ip",
    "Source IP",
    "dst_ip",
    "Dst IP",
    "destination_ip",
    "Destination IP",
    "ip",
    "IP",
    "domain",
    "Domain",
    "fqdn",
    "FQDN",
    "hostname",
    "Hostname",
    "url",
    "URL",
    "hash",
    "Hash",
    "sha256",
    "SHA256",
    "sha1",
    "SHA1",
    "md5",
    "MD5",
)

_IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-)){1,}$"
)
_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
_MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
_SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")

_TYPE_PRIORITY: Dict[str, int] = {
    "public_ip": 90,
    "domain": 80,
    "url": 75,
    "hostname": 60,
    "hash_sha256": 55,
    "hash_sha1": 50,
    "hash_md5": 45,
    "private_ip": 10,
}


SKIP_NO_INDICATOR = "no_indicator_in_record"
SKIP_PRIVATE_IP = "private_ip_not_queryable"
SKIP_POLICY = "enrichment_disabled_by_policy"


@dataclass
class IndicatorCandidate:

    available: bool
    chosen_indicator: Optional[str] = None
    indicator_type: Optional[str] = None
    all_candidates: List[Dict[str, Any]] = field(default_factory=list)
    is_private_ip: bool = False
    reason: str = ""
    skip_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "available": self.available,
            "chosen_indicator": self.chosen_indicator,
            "indicator_type": self.indicator_type,
            "all_candidates": list(self.all_candidates),
            "is_private_ip": self.is_private_ip,
            "reason": self.reason,
            "skip_reason": self.skip_reason,
        }


def _parse_ipv4(value: str) -> Optional[Tuple[int, int, int, int]]:
    m = _IPV4_RE.match(value or "")
    if not m:
        return None
    try:
        octets = tuple(int(g) for g in m.groups())
    except ValueError:
        return None
    if any(o < 0 or o > 255 for o in octets):
        return None
    return octets


def _is_private_ipv4(value: str) -> bool:
    octets = _parse_ipv4(value)
    if octets is None:
        return False
    a, b, _c, _d = octets
    if a == 10:
        return True
    if a == 172 and 16 <= b <= 31:
        return True
    if a == 192 and b == 168:
        return True
    if a == 127:
        return True
    if a == 169 and b == 254:
        return True
    if a == 100 and 64 <= b <= 127:
        return True
    if a == 0:
        return True
    if a == 255:
        return True
    return False


def _classify_indicator(value: str) -> Optional[str]:
    v = (value or "").strip()
    if not v:
        return None

    if _IPV4_RE.match(v):
        return "private_ip" if _is_private_ipv4(v) else "public_ip"

    if _URL_RE.match(v):
        return "url"

    if _SHA256_RE.match(v):
        return "hash_sha256"
    if _SHA1_RE.match(v):
        return "hash_sha1"
    if _MD5_RE.match(v):
        return "hash_md5"

    if "." in v and _DOMAIN_RE.match(v):
        return "domain"

    if re.match(r"^[A-Za-z0-9][A-Za-z0-9\-_]{1,62}$", v):
        return "hostname"

    return None


def _coerce_to_str(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, float):
        if math.isnan(value):
            return None
        value = int(value) if value.is_integer() else value
    s = str(value).strip()
    if not s or s.lower() in {"nan", "none", "null"}:
        return None
    return s


def extract_indicator(
    record: Mapping[str, Any],
    *,
    allow_private_ips: bool = False,
    extra_keys: Optional[Tuple[str, ...]] = None,
) -> IndicatorCandidate:
    keys = tuple(INDICATOR_KEYS) + tuple(extra_keys or ())
    seen: set = set()
    candidates: List[Dict[str, Any]] = []

    for key in keys:
        if key not in record:
            continue
        s = _coerce_to_str(record[key])
        if not s or s in seen:
            continue
        seen.add(s)
        kind = _classify_indicator(s)
        if not kind:
            continue
        is_priv = kind == "private_ip"
        candidates.append(
            {
                "key": key,
                "value": s,
                "type": kind,
                "is_private": bool(is_priv),
                "priority": _TYPE_PRIORITY.get(kind, 0),
            }
        )

    if not candidates:
        return IndicatorCandidate(
            available=False,
            reason="no indicator fields found in record",
            skip_reason=SKIP_NO_INDICATOR,
        )

    public_candidates = [c for c in candidates if not c["is_private"]]
    if public_candidates:
        chosen = max(public_candidates, key=lambda c: (c["priority"],))
        return IndicatorCandidate(
            available=True,
            chosen_indicator=chosen["value"],
            indicator_type=chosen["type"],
            all_candidates=candidates,
            is_private_ip=False,
            reason=f"selected {chosen['type']} from '{chosen['key']}'",
        )

    private = max(candidates, key=lambda c: (c["priority"],))
    if allow_private_ips:
        return IndicatorCandidate(
            available=True,
            chosen_indicator=private["value"],
            indicator_type=private["type"],
            all_candidates=candidates,
            is_private_ip=True,
            reason=f"private-IP enrichment explicitly allowed ({private['value']})",
        )

    return IndicatorCandidate(
        available=False,
        chosen_indicator=None,
        indicator_type=None,
        all_candidates=candidates,
        is_private_ip=True,
        reason=(
            "every candidate is inside RFC1918 / loopback / CGNAT -- "
            "OTX lookup would leak internal topology"
        ),
        skip_reason=SKIP_PRIVATE_IP,
    )
