from __future__ import annotations

from typing import Tuple

RISK_TIER_BANDS = (
    (75, "Critical"),
    (50, "Malicious"),
    (25, "Suspicious"),
    (0, "Benign"),
)


def risk_tier(score: int) -> str:
    score = int(max(0, min(100, score)))
    for threshold, label in RISK_TIER_BANDS:
        if score >= threshold:
            return label
    return "Benign"


_MAX_ENRICHMENT_DELTA = 15.0

_MAX_IMPACT_FACTOR = 1.20


def compose_risk_score(
    *,
    malicious_probability: float,
    flow_signal_count: int,
    max_flow_signals: int = 5,
    enrichment_confidence: float = 0.0,
) -> int:
    prob = max(0.0, min(1.0, float(malicious_probability)))
    base = prob * 100.0

    ratio = min(float(flow_signal_count) / max(1, max_flow_signals), 1.0)
    impact_factor = 1.0 + ratio * (_MAX_IMPACT_FACTOR - 1.0)

    gate = min(1.0, prob + 0.25)
    enrichment_delta = (
        max(0.0, float(enrichment_confidence)) * _MAX_ENRICHMENT_DELTA * gate
    )

    score = base * impact_factor + enrichment_delta
    return int(max(0, min(100, round(score))))


def tier_and_score(
    *,
    malicious_probability: float,
    flow_signal_count: int,
    enrichment_confidence: float = 0.0,
) -> Tuple[int, str]:
    score = compose_risk_score(
        malicious_probability=malicious_probability,
        flow_signal_count=flow_signal_count,
        enrichment_confidence=enrichment_confidence,
    )
    return score, risk_tier(score)
