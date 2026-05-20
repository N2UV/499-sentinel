from __future__ import annotations

from typing import Any, Dict, FrozenSet, Mapping, Tuple

_VERDICT_GROUPS: Tuple[Tuple[FrozenSet[str], str], ...] = (
    (
        frozenset({"MALICIOUS"}),
        "The ML specialist reached a MALICIOUS verdict",
    ),
    (
        frozenset({"BENIGN", "LIKELY BENIGN", "LIKELY_BENIGN"}),
        "The ML specialist reached a benign / low-malice verdict",
    ),
    (
        frozenset({"INVESTIGATE", "SUSPICIOUS"}),
        "The ML specialist recommends investigation rather than a hard benign/malicious call",
    ),
)

_RISK_NEXT_DEFAULT: Dict[str, str] = {
    "CRITICAL": "Recommended next action: contain and escalate per critical SLA.",
    "HIGH": "Recommended next action: investigate, contain if confirmed, and document.",
    "MEDIUM": "Recommended next action: validate against internal telemetry before blocking.",
    "UNKNOWN": "Recommended next action: validate against internal telemetry before blocking.",
}
_RISK_NEXT_FALLBACK = "Recommended next action: monitor and retain for trend analysis."


def generate_justification(threat: Mapping[str, Any]) -> str:
    verdict = _clean_str(threat.get("verdict"), "UNKNOWN").upper()
    risk_level = _clean_str(threat.get("risk_level"), "UNKNOWN").upper()
    attack_type = _clean_str(threat.get("attack_type"), "")
    indicator = _clean_str(threat.get("indicator"), "")
    probability = threat.get("probability")
    risk_score = threat.get("risk_score")
    rec_action = _clean_str(threat.get("recommended_action"), "")

    ti = threat.get("threat_intel") or {}
    otx_block = ti.get("otx") if isinstance(ti.get("otx"), Mapping) else {}
    if not otx_block:
        legacy = threat.get("otx") or {}
        if isinstance(legacy, Mapping) and legacy:
            otx_block = {
                "reputation": legacy.get("reputation"),
                "pulse_count": legacy.get("pulse_count"),
                "source": threat.get("otx_source"),
                "available": False,
            }

    otx_reputation = _clean_str(otx_block.get("reputation"), "unknown").lower()
    pulse_count = otx_block.get("pulse_count")
    otx_src = _clean_str(otx_block.get("source"), "").lower()
    otx_available = bool(otx_block.get("available")) and otx_src == "live"
    otx_err = otx_block.get("error")

    corroborates = otx_available and otx_reputation in ("malicious", "suspicious")

    if indicator:
        det = f"This case concerns observable indicator «{indicator}»."
        if attack_type and attack_type.lower() not in ("n/a", "none", "unknown", ""):
            det += f" The detection pipeline labelled activity as {attack_type}."
    elif attack_type and attack_type.lower() not in ("n/a", "none", "unknown", ""):
        det = (
            f"The pipeline classified this event under attack type "
            f"«{attack_type}» with no single indicator string attached."
        )
    else:
        det = "The pipeline processed this security event from the supplied feature vector."

    vtxt = "The ML output did not yield a definitive malicious/benign label"
    for group, intro in _VERDICT_GROUPS:
        if verdict in group:
            vtxt = intro
            break
    if _is_number(probability):
        vtxt += f" (malicious probability about {_pct(probability)})."
    else:
        vtxt += "."

    ev_parts = []
    if _is_number(risk_score):
        ev_parts.append(f"composite risk score {int(float(risk_score))}/100")
    if _is_number(probability):
        ev_parts.append(f"model probability {_pct(probability)}")
    if attack_type and attack_type.lower() not in ("n/a", "none", "unknown", ""):
        ev_parts.append(f"attack type {attack_type}")
    if corroborates:
        otx_ev = f"OTX reputation {otx_reputation}"
        if _is_positive_int(pulse_count):
            otx_ev += f", pulse count {int(pulse_count)}"
        ev_parts.append(otx_ev + " (corroborating threat intelligence)")
    elif otx_src == "skipped":
        r = str(otx_err or "not applicable").strip()
        ev_parts.append(f"OTX was skipped ({r})")
    elif otx_src == "error":
        ev_parts.append(
            "External threat intelligence (OTX) was unavailable during analysis"
        )
    elif otx_available and otx_reputation not in ("", "unknown"):
        otx_ev = f"OTX reputation {otx_reputation}"
        if _is_positive_int(pulse_count):
            otx_ev += f", pulse count {int(pulse_count)}"
        ev_parts.append(otx_ev)
    elif otx_available:
        ev_parts.append("OTX returned a neutral or empty reputation for this indicator")
    if indicator:
        ev_parts.append(f"indicator {indicator}")
    evidence = (
        "Evidence considered includes: " + "; ".join(ev_parts) + "."
        if ev_parts
        else "Evidence is limited to the model scores supplied with this record."
    )

    if otx_src == "error":
        uncer = (
            "External threat intelligence was unavailable, but ML and rules still "
            "proceeded for triage."
        )
    elif otx_src == "skipped":
        r = str(otx_err or "").strip() or "see evidence above"
        uncer = f"OTX was not queried for this observation ({r}); rely on model output."
    elif not otx_available:
        if indicator:
            uncer = (
                "External threat intelligence was not available for this indicator; "
                "ML and rules still proceeded."
            )
        else:
            uncer = (
                "External threat intelligence was not available for this observation; "
                "ML and rules still proceeded."
            )
    else:
        mal_model = verdict == "MALICIOUS"
        mal_otx = otx_reputation == "malicious"
        sus_otx = otx_reputation == "suspicious"
        benign_otx = otx_reputation in ("clean", "benign")
        benign_model = verdict in ("BENIGN", "LIKELY BENIGN", "LIKELY_BENIGN")
        if (mal_model and benign_otx) or (benign_model and (mal_otx or sus_otx)):
            uncer = (
                "The model and OTX evidence disagree, so analyst review is "
                "required before containment."
            )
        elif mal_model and (mal_otx or sus_otx):
            uncer = (
                "Model scores and corroborating threat intelligence both support "
                "heightened concern."
            )
        elif benign_model and benign_otx:
            uncer = "Model and OTX are broadly aligned toward a lower-priority outcome."
        else:
            uncer = (
                "Intel alignment is mixed or partial; use cohort judgment if "
                "the observation is high impact."
            )

    if rec_action:
        nxt = f"Recommended operational step: {rec_action}"
    else:
        nxt = _RISK_NEXT_DEFAULT.get(risk_level, _RISK_NEXT_FALLBACK)

    parts = [det, vtxt, evidence, uncer, nxt]
    return " ".join(p.strip() for p in parts if p and str(p).strip())


def _clean_str(value: Any, default: str) -> str:
    if value is None:
        return default
    s = str(value).strip()
    return s if s else default


def _is_number(value: Any) -> bool:
    try:
        float(value)
        return True
    except (TypeError, ValueError):
        return False


def _is_positive_int(value: Any) -> bool:
    try:
        return int(value) > 0
    except (TypeError, ValueError):
        return False


def _pct(value: Any) -> str:
    try:
        f = float(value)
    except (TypeError, ValueError):
        return "n/a"
    if f <= 1.5:
        f *= 100.0
    return f"{f:.1f}%"
