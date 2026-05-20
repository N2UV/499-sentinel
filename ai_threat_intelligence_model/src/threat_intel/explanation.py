from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .scorer import nca_severity

AGREEMENT_LABELS: Dict[str, str] = {
    "agree_malicious": "ML + OTX agree (malicious)",
    "agree_benign": "ML + OTX agree (benign)",
    "disagreement_ml_malicious": "ML flags malicious; OTX clean (disagreement)",
    "disagreement_ml_benign": "ML flags benign; OTX suspicious (disagreement)",
    "otx_unavailable": "OTX unavailable",
}


@dataclass
class AnalystSignals:

    risk_level: str
    severity: str
    response_timeframe: str
    confidence_level: str
    agreement_flag: str
    agreement_label: str
    distance_from_threshold: float
    evidence_basis: str
    uncertainty_level: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _confidence_level_from_distance(distance: float) -> str:
    if distance >= 0.60:
        return "HIGH"
    if distance >= 0.25:
        return "MEDIUM"
    return "LOW"


def _agreement_flag(
    *,
    is_malicious: bool,
    enrichment: Mapping[str, Any],
) -> str:
    if not enrichment or not enrichment.get("available", True):
        return "otx_unavailable"
    if not enrichment.get("queried", True):

        return "otx_unavailable"
    reputation = str(enrichment.get("reputation") or "unknown").lower()
    if reputation == "unknown":
        return "otx_unavailable"

    otx_malicious = reputation in ("malicious", "suspicious")
    otx_clean = reputation == "clean"

    if is_malicious and otx_malicious:
        return "agree_malicious"
    if is_malicious and otx_clean:
        return "disagreement_ml_malicious"
    if (not is_malicious) and otx_clean:
        return "agree_benign"
    if (not is_malicious) and otx_malicious:
        return "disagreement_ml_benign"
    return "otx_unavailable"


def _evidence_basis_from(
    *,
    agreement_flag: str,
    source_model: str,
    fallback_used: bool,
) -> str:
    if source_model == "anomaly_fallback" or fallback_used:
        return "manual_review"
    if source_model == "none":
        return "routing_only"
    if agreement_flag in ("agree_malicious", "agree_benign"):
        return "model_plus_otx"
    return "model_only"


def _uncertainty_level_from(
    *,
    agreement_flag: str,
    confidence_level: str,
    fallback_used: bool,
) -> str:
    if fallback_used or confidence_level == "LOW":
        return "high"
    if agreement_flag.startswith("disagreement"):
        return "high"
    if confidence_level == "MEDIUM":
        return "medium"
    if confidence_level == "HIGH" and agreement_flag == "otx_unavailable":
        return "medium"
    return "low"


def derive_analyst_signals(
    *,
    malicious_probability: float,
    threshold: float,
    is_malicious: bool,
    risk_score: int,
    enrichment: Optional[Mapping[str, Any]] = None,
    source_model: str = "",
    fallback_used: bool = False,
) -> AnalystSignals:
    p = max(0.0, min(1.0, float(malicious_probability)))
    thr = max(0.01, min(0.99, float(threshold)))

    denom = max(thr, 1.0 - thr)
    distance = abs(p - thr) / denom
    distance = max(0.0, min(1.0, distance))

    severity_label, response_timeframe = nca_severity(int(risk_score))
    flag = _agreement_flag(is_malicious=is_malicious, enrichment=enrichment or {})
    conf_level = _confidence_level_from_distance(distance)
    evidence = _evidence_basis_from(
        agreement_flag=flag,
        source_model=source_model or "",
        fallback_used=fallback_used,
    )
    uncertainty = _uncertainty_level_from(
        agreement_flag=flag,
        confidence_level=conf_level,
        fallback_used=fallback_used,
    )

    return AnalystSignals(
        risk_level=severity_label,
        severity=severity_label,
        response_timeframe=response_timeframe,
        confidence_level=conf_level,
        agreement_flag=flag,
        agreement_label=AGREEMENT_LABELS.get(flag, flag),
        distance_from_threshold=round(distance, 4),
        evidence_basis=evidence,
        uncertainty_level=uncertainty,
    )


def recommended_action_from(
    *,
    is_malicious: bool,
    signals: AnalystSignals,
    malicious_probability: float,
) -> str:
    if signals.evidence_basis == "manual_review":
        return "MANUAL REVIEW"
    flag = signals.agreement_flag
    conf = signals.confidence_level

    if flag == "agree_malicious":
        return "BLOCK" if conf == "HIGH" else "CONTAIN"
    if flag == "disagreement_ml_malicious":
        return "BLOCK" if conf == "HIGH" else "INVESTIGATE"
    if flag == "disagreement_ml_benign":
        return "WATCHLIST"
    if flag == "agree_benign":
        return "NO ACTION"

    if is_malicious:
        if malicious_probability >= 0.65:
            return "BLOCK"
        return "INVESTIGATE"
    if malicious_probability >= 0.40:
        return "MONITOR"
    return "NO ACTION"


def attack_reliability_from(
    attack_type: Optional[str],
    attack_type_confidence: Optional[float],
) -> str:
    if not attack_type:
        return "none"
    if attack_type_confidence is None:
        return "low"
    c = float(attack_type_confidence)
    if c >= 0.70:
        return "high"
    if c >= 0.45:
        return "medium"
    return "low"


def _render_short(
    routing_info: Mapping[str, Any],
    prediction: Mapping[str, Any],
    signals: AnalystSignals,
) -> str:
    verdict = str(prediction.get("verdict", "UNKNOWN"))
    p = float(prediction.get("probability", 0.0))
    source = str(routing_info.get("selected_model", "unknown"))
    return (
        f"{verdict} with {signals.confidence_level} confidence (P={p:.2f}) "
        f"from specialist '{source}'; {signals.agreement_label}."
    )


def _detailed_routing_and_model(
    routing_info: Mapping[str, Any],
    prediction: Mapping[str, Any],
    signals: AnalystSignals,
) -> str:
    name = str(routing_info.get("selected_model", "unknown"))
    route_conf = float(routing_info.get("confidence", 0.0))
    if name in ("none", "anomaly_fallback"):
        return (
            f"The router could not match this record to any trained "
            f"specialist (top schema score {route_conf:.0%}); the verdict "
            "is deferred to manual review."
        )
    p = float(prediction.get("probability", 0.0))
    thr = float(prediction.get("threshold", 0.5))
    thr_mode = str(prediction.get("threshold_mode", "default"))
    verdict = str(prediction.get("verdict", "UNKNOWN"))
    direction = "above" if p >= thr else "below"
    return (
        f"Routed to the '{name}' specialist ({route_conf:.0%} schema match); "
        f"P={p:.2f} {direction} the {thr_mode} threshold {thr:.2f} "
        f"-> verdict {verdict} at {signals.confidence_level.lower()} confidence."
    )


def _detailed_attack(prediction: Mapping[str, Any]) -> Optional[str]:
    atk = prediction.get("attack_type")
    if not atk:
        return None
    atk_conf_raw = prediction.get("attack_type_confidence")
    reliability = attack_reliability_from(atk, atk_conf_raw)
    if atk_conf_raw is None:
        return (
            f"Attack-type label: {atk} (supporting evidence only, "
            "uncalibrated confidence)."
        )
    conf_str = f"{float(atk_conf_raw):.2f}"
    if reliability == "high":
        return f"Attack-type label: {atk} (high-confidence, {conf_str})."
    if reliability == "medium":
        return (
            f"Attack-type label: {atk} (tentative, {conf_str}; corroborate "
            "before family-specific action)."
        )
    return (
        f"Attack-type label: {atk} (supporting evidence only, "
        f"{conf_str}; do not rely on the family label without review)."
    )


def _detailed_enrichment(
    enrichment: Mapping[str, Any],
    signals: AnalystSignals,
) -> str:
    if not enrichment or not enrichment.get("available", True):
        reason = str(
            enrichment.get("reason")
            or enrichment.get("skip_reason")
            or "no indicator available"
        )
        return f"OTX enrichment was not consulted ({reason})."
    rep = str(enrichment.get("reputation") or "unknown")
    flag = signals.agreement_flag
    if flag == "agree_malicious":
        return f"OTX reports the indicator as {rep}, reinforcing the verdict."
    if flag == "disagreement_ml_malicious":
        return (
            f"OTX reports the indicator as {rep}; the verdict therefore "
            "relies primarily on model evidence."
        )
    if flag == "agree_benign":
        return "OTX reports the indicator as clean, consistent with the benign verdict."
    if flag == "disagreement_ml_benign":
        return (
            f"OTX reports the indicator as {rep}, conflicting with the "
            "benign model verdict; a watchlist entry is recommended."
        )
    return "OTX returned no actionable context for this indicator."


def _detailed_final(
    signals: AnalystSignals,
    recommended_action: str,
) -> str:
    return (
        f"Assessed as {signals.risk_level.upper()} risk -- recommended action "
        f"{recommended_action.upper()} ({signals.response_timeframe})."
    )


def _render_detailed(
    routing_info: Mapping[str, Any],
    prediction: Mapping[str, Any],
    enrichment: Mapping[str, Any],
    signals: AnalystSignals,
    recommended_action: str,
) -> str:
    parts: List[str] = [_detailed_routing_and_model(routing_info, prediction, signals)]
    atk = _detailed_attack(prediction)
    if atk:
        parts.append(atk)
    parts.append(_detailed_enrichment(enrichment or {}, signals))
    parts.append(_detailed_final(signals, recommended_action))
    return " ".join(p.strip() for p in parts if p)


def _pick(seed_tokens: Tuple[Any, ...], pool: List[str]) -> str:
    if not pool:
        return ""
    h = hash(tuple(str(t) for t in seed_tokens)) & 0xFFFFFFFF
    return pool[h % len(pool)]


def _elite_routing(
    routing_info: Mapping[str, Any],
    seed: Tuple[Any, ...],
) -> str:
    name = str(routing_info.get("selected_model", "unknown"))
    conf = float(routing_info.get("confidence", 0.0))
    margin = float(routing_info.get("margin_vs_second_best", 1.0))
    stage = str(routing_info.get("stage_reached", "schema"))
    if name in ("none", "anomaly_fallback"):
        return (
            "The record could not be matched to a trained specialist "
            f"(top routing score {conf:.0%}); escalated to manual review."
        )
    stems = [
        f"Routed to the '{name}' specialist",
        f"Record assigned to the '{name}' specialist",
    ]
    stem = _pick(seed + ("routing",), stems)
    if stage == "explicit":
        basis = "via trusted source metadata"
    elif stage == "prediction_confidence":
        basis = f"after second-opinion tie-break ({conf:.0%}, margin {margin:.2f})"
    elif stage == "feature_coverage":
        basis = f"after feature-coverage tie-break ({conf:.0%})"
    else:
        basis = f"by schema compatibility ({conf:.0%} match, margin {margin:.0%})"
    return f"{stem} {basis}."


def _elite_detection(
    prediction: Mapping[str, Any],
    signals: AnalystSignals,
    seed: Tuple[Any, ...],
) -> str:
    p = float(prediction.get("probability", 0.0))
    thr = float(prediction.get("threshold", 0.5))
    thr_mode = str(prediction.get("threshold_mode", "default"))
    verdict = str(prediction.get("verdict", "UNKNOWN"))
    dist = signals.distance_from_threshold
    direction = "above" if p >= thr else "below"
    return (
        f"Specialist returned P={p:.2f} ({direction} the {thr_mode} threshold "
        f"{thr:.2f} by {dist:.0%}), yielding a {signals.confidence_level} "
        f"confidence verdict of {verdict}."
    )


def _elite_attack(
    prediction: Mapping[str, Any],
    seed: Tuple[Any, ...],
) -> Optional[str]:
    atk = prediction.get("attack_type")
    if not atk:
        return None
    atk_conf_raw = prediction.get("attack_type_confidence")
    atk_conf = float(atk_conf_raw) if atk_conf_raw is not None else None
    reliability = attack_reliability_from(atk, atk_conf_raw)
    conf_str = f"{atk_conf:.2f}" if atk_conf is not None else "uncalibrated"

    if reliability == "high":
        return (
            f"Attack-type (secondary): {atk} family at high confidence "
            f"({conf_str})."
        )
    if reliability == "medium":
        return (
            f"Attack-type (secondary, tentative): resembles the {atk} family "
            f"at {conf_str}; corroborate before family-specific response."
        )
    return (
        f"Attack-type (supporting only): label '{atk}' at {conf_str} is weak; "
        "do not rely on the family label without analyst review."
    )


def _elite_intel(
    enrichment: Mapping[str, Any],
    signals: AnalystSignals,
    seed: Tuple[Any, ...],
) -> str:
    flag = signals.agreement_flag
    rep = str(enrichment.get("reputation") or "unknown")
    pulses = enrichment.get("pulse_count")
    tags = enrichment.get("tags") or []
    indicator = enrichment.get("indicator")

    if not enrichment or not enrichment.get("queried", False):
        skip = str(
            enrichment.get("skip_reason")
            or enrichment.get("reason")
            or "no indicator available"
        )
        return f"OTX was not consulted ({skip}); no independent corroboration."

    extras: List[str] = []
    if pulses is not None:
        extras.append(f"{pulses} pulses")
    if tags:
        extras.append("tags: " + ", ".join(str(t) for t in tags[:3]))
    extras_clause = f" [{'; '.join(extras)}]" if extras else ""
    ind_clause = f" for {indicator}" if indicator else ""

    if flag == "agree_malicious":
        return f"OTX{ind_clause} reports the indicator as {rep}{extras_clause}, reinforcing the verdict."
    if flag == "disagreement_ml_malicious":
        return (
            f"OTX{ind_clause} reports the indicator as {rep}{extras_clause}; "
            "the verdict relies primarily on model evidence."
        )
    if flag == "agree_benign":
        return f"OTX{ind_clause} is consistent with benign activity ({rep}{extras_clause})."
    if flag == "disagreement_ml_benign":
        return (
            f"OTX{ind_clause} flags the indicator as {rep}{extras_clause} "
            "despite the benign model verdict; watchlist the record."
        )
    return f"OTX{ind_clause} returned no actionable context."


_UNCERTAINTY_SHORT: Dict[Tuple[str, str], str] = {
    ("low", "model_only"): "uncertainty low (model-only)",
    ("low", "model_plus_otx"): "uncertainty low (model + OTX agree)",
    ("medium", "model_only"): "uncertainty medium (model-only, near threshold)",
    ("medium", "model_plus_otx"): "uncertainty medium (model + OTX)",
    ("high", "model_only"): "uncertainty high (near threshold, no OTX)",
    ("high", "model_plus_otx"): "uncertainty high (model + OTX disagree)",
    ("high", "routing_only"): "uncertainty high (no specialist matched)",
    ("high", "manual_review"): "uncertainty high (escalated for review)",
}


def _elite_recommendation(
    signals: AnalystSignals,
    recommended_action: str,
    prediction: Mapping[str, Any],
) -> str:
    action = recommended_action.upper()
    stems = {
        "BLOCK": "block and contain",
        "CONTAIN": "contain and escalate for incident response",
        "INVESTIGATE": "investigate",
        "WATCHLIST": "add to watchlist for monitoring",
        "MONITOR": "keep under passive monitoring",
        "NO ACTION": "no immediate action required",
        "MANUAL REVIEW": "route to human analyst for triage",
    }
    stem = stems.get(action, f"apply {action}")
    unc_key = (signals.uncertainty_level, signals.evidence_basis)
    unc_clause = _UNCERTAINTY_SHORT.get(
        unc_key,
        f"uncertainty {signals.uncertainty_level} "
        f"({signals.evidence_basis.replace('_', ' ')})",
    )

    suffix = ""
    if signals.evidence_basis == "model_only":
        suffix = "; verdict is provisional pending external corroboration"
    atk_reliability = attack_reliability_from(
        prediction.get("attack_type"),
        prediction.get("attack_type_confidence"),
    )
    if atk_reliability == "low":
        suffix += "; analyst review required before family-specific blocking"

    return (
        f"Recommendation: {stem} -- {signals.risk_level.upper()} risk, "
        f"{signals.response_timeframe}; {unc_clause}{suffix}."
    )


def _render_elite(
    routing_info: Mapping[str, Any],
    prediction: Mapping[str, Any],
    enrichment: Mapping[str, Any],
    signals: AnalystSignals,
    recommended_action: str,
) -> str:
    seed = (
        routing_info.get("selected_model"),
        signals.agreement_flag,
        signals.confidence_level,
        signals.uncertainty_level,
    )
    parts: List[str] = [
        _elite_routing(routing_info, seed),
        _elite_detection(prediction, signals, seed),
    ]
    atk = _elite_attack(prediction, seed)
    if atk:
        parts.append(atk)
    parts.append(_elite_intel(enrichment or {}, signals, seed))
    parts.append(_elite_recommendation(signals, recommended_action, prediction))
    return " ".join(p.strip() for p in parts if p)


def build_explanation(
    *,
    routing_info: Mapping[str, Any],
    prediction: Mapping[str, Any],
    enrichment: Mapping[str, Any],
    signals: AnalystSignals,
    recommended_action: str,
    mode: str = "detailed",
) -> str:
    mode = (mode or "detailed").lower()
    if mode == "short":
        return _render_short(routing_info, prediction, signals)
    if mode == "elite":
        return _render_elite(
            routing_info,
            prediction,
            enrichment or {},
            signals,
            recommended_action,
        )
    return _render_detailed(
        routing_info,
        prediction,
        enrichment or {},
        signals,
        recommended_action,
    )
