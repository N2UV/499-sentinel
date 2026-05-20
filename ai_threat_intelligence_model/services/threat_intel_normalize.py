from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional


def _utcnow_iso() -> str:
    return (
        datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    )


def _to_int(value: Any) -> int:
    if value is None:
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _rep_normalize(value: Any) -> str:
    s = str(value or "").strip().lower()
    if s in ("benign",):
        return "clean"
    if s in ("malicious", "suspicious", "clean", "unknown"):
        return s
    if s:
        return "unknown"
    return "unknown"


def build_threat_intel_otx(
    enrichment: Optional[Mapping[str, Any]],
    *,
    indicator: Optional[str],
    indicator_type: Optional[str],
) -> Dict[str, Any]:
    queried_at = _utcnow_iso()
    enr: Mapping[str, Any] = enrichment if isinstance(enrichment, Mapping) else {}

    ind = (indicator if indicator is not None else enr.get("indicator")) or ""
    ind = str(ind).strip()
    itype = indicator_type if indicator_type is not None else enr.get("indicator_type")
    itype_s = str(itype).strip() if itype else ""

    providers = (
        enr.get("providers") if isinstance(enr.get("providers"), Mapping) else {}
    )
    prov = providers.get("otx") if isinstance(providers, Mapping) else None
    prov = prov if isinstance(prov, Mapping) else {}

    skip_reason = enr.get("skip_reason")
    enr_skipped = (
        bool(enr.get("skipped"))
        or str(enr.get("source") or "").strip().lower() == "skipped"
    )

    if not prov:
        if str(enr.get("source") or "").strip().lower() == "error":
            err = str(enr.get("error") or "OTX enrichment failed").strip()
            return {
                "otx": {
                    "available": False,
                    "queried": bool(enr.get("queried", True)),
                    "source": "error",
                    "indicator": ind,
                    "indicator_type": itype_s,
                    "reputation": "unknown",
                    "pulse_count": 0,
                    "tags": [],
                    "error": err[:240],
                    "queried_at": queried_at,
                }
            }
        reason = str(
            skip_reason
            or ("no indicator" if not ind else "OTX provider returned no data")
        ).strip()
        return {
            "otx": {
                "available": False,
                "queried": bool(enr.get("queried")),
                "source": "skipped" if enr_skipped or not ind else "skipped",
                "indicator": ind,
                "indicator_type": itype_s,
                "reputation": "unknown",
                "pulse_count": 0,
                "tags": [],
                "error": reason,
                "queried_at": queried_at,
            }
        }

    prov_source = str(prov.get("source") or "").strip().lower()
    is_mock_flag = bool(prov.get("mock", True))

    is_live = prov_source == "live" and not is_mock_flag

    if prov_source == "skipped":
        reason = (
            str(prov.get("reason") or prov.get("error") or skip_reason or "").strip()
            or "private/local/invalid/no indicator"
        )
        return {
            "otx": {
                "available": False,
                "queried": False,
                "source": "skipped",
                "indicator": ind or str(prov.get("indicator") or "").strip(),
                "indicator_type": itype_s,
                "reputation": "unknown",
                "pulse_count": 0,
                "tags": [],
                "error": reason,
                "queried_at": queried_at,
            }
        }

    if prov_source == "error":
        err = str(prov.get("error") or enr.get("error") or "OTX request failed").strip()
        return {
            "otx": {
                "available": False,
                "queried": True,
                "source": "error",
                "indicator": ind or str(prov.get("indicator") or "").strip(),
                "indicator_type": itype_s,
                "reputation": "unknown",
                "pulse_count": 0,
                "tags": [],
                "error": err[:240],
                "queried_at": queried_at,
            }
        }

    if is_live:
        tags_raw = prov.get("tags") or []
        tags = [str(t).lower() for t in tags_raw if isinstance(t, (str, int, float))]
        pulse = _to_int(prov.get("pulse_count"))
        rep = _rep_normalize(prov.get("reputation"))
        return {
            "otx": {
                "available": True,
                "queried": True,
                "source": "live",
                "indicator": ind or str(prov.get("indicator") or "").strip(),
                "indicator_type": itype_s,
                "reputation": rep,
                "pulse_count": pulse,
                "tags": tags[:32],
                "error": None,
                "queried_at": queried_at,
            }
        }

    if prov_source == "mock" or is_mock_flag:
        reason = str(
            prov.get("reason") or skip_reason or "OTX API key not configured"
        ).strip()
        return {
            "otx": {
                "available": False,
                "queried": False,
                "source": "skipped",
                "indicator": ind or str(prov.get("indicator") or "").strip(),
                "indicator_type": itype_s,
                "reputation": "unknown",
                "pulse_count": 0,
                "tags": [],
                "error": reason or "OTX API key not configured",
                "queried_at": queried_at,
            }
        }

    return {
        "otx": {
            "available": False,
            "queried": False,
            "source": "skipped",
            "indicator": ind,
            "indicator_type": itype_s,
            "reputation": "unknown",
            "pulse_count": 0,
            "tags": [],
            "error": str(skip_reason or "no enrichment data").strip()
            or "no enrichment data",
            "queried_at": queried_at,
        }
    }


def otx_block_email_prefix(otx: Mapping[str, Any]) -> str:
    if not isinstance(otx, Mapping):
        return "OTX no enrichment data"
    src = str(otx.get("source") or "")
    err = otx.get("error")
    if otx.get("available") and src == "live":
        rep = str(otx.get("reputation") or "unknown")
        pulses = otx.get("pulse_count")
        tags = otx.get("tags") or []
        parts = [f"Reputation: {rep}"]
        if pulses is not None:
            parts.append(f"Pulses: {pulses}")
        if isinstance(tags, list) and tags:
            parts.append(f"Tags: {', '.join(str(t) for t in tags[:5])}")
        return " | ".join(parts)
    if src == "error":
        return f"Unavailable — {err or 'error'}"
    if src == "skipped":
        return f"Skipped — {err or 'private/local/invalid/no indicator'}"
    return "OTX no enrichment data"


def otx_block_ui_summary(otx: Mapping[str, Any]) -> str:
    if not isinstance(otx, Mapping):
        return "OTX no enrichment data"
    src = str(otx.get("source") or "")
    err = otx.get("error")
    if otx.get("available") and src == "live":
        rep = str(otx.get("reputation") or "unknown")
        pulses = otx.get("pulse_count")
        tags = otx.get("tags") or []
        bits = [f"Reputation: {rep}"]
        if pulses is not None:
            bits.append(f"Pulses: {pulses}")
        if isinstance(tags, list) and tags:
            bits.append(f"Tags: {', '.join(str(t) for t in tags[:8])}")
        return " | ".join(bits)
    if src == "error":
        return f"OTX unavailable — {err or 'error'}"
    if src == "skipped":
        return f"OTX skipped — {err or 'private/local/invalid/no indicator'}"
    return "OTX no enrichment data"


def flat_otx_from_threat_intel(ti: Mapping[str, Any]) -> Dict[str, Any]:
    otx = ti.get("otx") if isinstance(ti.get("otx"), Mapping) else {}
    if otx.get("available") and str(otx.get("source")) == "live":
        tags = otx.get("tags") or []
        return {
            "otx_reputation": str(otx.get("reputation") or "unknown"),
            "otx_pulse_count": _to_int(otx.get("pulse_count")),
            "otx_tags": list(tags) if isinstance(tags, list) else [],
        }
    return {"otx_reputation": "unknown", "otx_pulse_count": 0, "otx_tags": []}
