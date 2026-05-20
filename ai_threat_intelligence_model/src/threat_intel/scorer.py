from __future__ import annotations

from typing import Optional, Tuple

from .schema import ClassificationResult, EnrichmentContext

NCA_SEVERITY_BANDS: list[tuple[int, str, str]] = [
    (
        90,
        "Critical",
        "Respond immediately — isolate affected systems within 30 minutes",
    ),
    (70, "High", "Contain and escalate to SOC within 4 hours"),
    (40, "Medium", "Investigate and remediate within 24 hours"),
    (20, "Low", "Monitor and document; review within 72 hours"),
    (0, "Informational", "Log for trend analysis — no immediate action required"),
]

NCA_TIMEFRAMES: dict[str, str] = {
    "critical": "Respond immediately — within 30 minutes",
    "high": "Respond within 4 hours",
    "medium": "Respond within 24 hours",
    "low": "Respond within 72 hours",
    "informational": "No immediate action required",
}


def nca_severity(score: int) -> Tuple[str, str]:
    for min_score, label, timeframe in NCA_SEVERITY_BANDS:
        if score >= min_score:
            return label, timeframe
    return "Informational", "Log for trend analysis — no immediate action required"


class RiskScorer:

    MAX_IMPACT_FACTOR: float = 1.20

    def __init__(self, max_impact_factor: float = MAX_IMPACT_FACTOR) -> None:
        self._max_impact = float(max_impact_factor)

    def score(
        self,
        classification: ClassificationResult,
        enrichment: Optional[EnrichmentContext] = None,
    ) -> int:
        base = classification.malicious_probability * 100.0

        impact_factor = 1.0
        if enrichment is not None:

            n_signals = len(enrichment.threat_indicators) + len(
                enrichment.flow_anomalies
            )

            max_signals = 5
            indicator_ratio = min(n_signals / max_signals, 1.0)
            impact_factor = 1.0 + indicator_ratio * (self._max_impact - 1.0)

        return max(0, min(100, round(base * impact_factor)))
