from __future__ import annotations

from typing import List, Optional, Tuple

from .feature_meaning import humanize_list
from .schema import ClassificationResult, EnrichmentContext
from .scorer import nca_severity

ACTION_THRESHOLDS: List[Tuple[int, str, str, str]] = [
    (
        90,
        "block",
        "Trigger immediate incident response. Isolate affected assets and block the traffic source.",
        "Respond immediately — within 30 minutes",
    ),
    (
        70,
        "contain",
        "Contain affected assets and escalate to the Security Operations Center (SOC).",
        "Respond within 4 hours",
    ),
    (
        40,
        "investigate",
        "Investigate the flow, validate host exposure, and remediate the finding.",
        "Respond within 24 hours",
    ),
    (
        20,
        "monitor",
        "Add to watchlist, monitor for recurrence, and document the event.",
        "Respond within 72 hours",
    ),
    (
        0,
        "log",
        "Log for trend analysis. No immediate action required.",
        "No immediate response required",
    ),
]


def recommended_action(risk_score: int) -> Tuple[str, str, str]:
    for threshold, verb, desc, timeframe in ACTION_THRESHOLDS:
        if risk_score >= threshold:
            return verb, desc, timeframe
    return "log", "Log for trend analysis.", "No immediate response required"


class ThreatExplainer:

    def explain(
        self,
        classification: ClassificationResult,
        enrichment: Optional[EnrichmentContext],
        risk_score: int,
        feature_contributions: Optional[List[Tuple[str, float]]] = None,
    ) -> Tuple[str, List[str]]:
        evidence: List[str] = []

        prob = classification.malicious_probability
        if classification.is_malicious:
            evidence.append(f"ML classifier: malicious ({prob:.0%} confidence)")
            if classification.attack_type not in ("unknown", "benign"):
                atk_str = f"Attack type: {classification.attack_type}"
                if classification.attack_type_confidence:
                    atk_str += f" ({classification.attack_type_confidence:.0%})"
                evidence.append(atk_str)
        else:
            evidence.append(f"ML classifier: benign ({1 - prob:.0%} confidence)")

        if enrichment:
            if enrichment.port_info:
                evidence.append(f"Destination: {enrichment.port_info}")
            if enrichment.protocol_info:
                evidence.append(f"Protocol: {enrichment.protocol_info}")
            for item in enrichment.flow_anomalies[:4]:
                evidence.append(item)
            for item in enrichment.threat_indicators[:3]:
                evidence.append(item)

        human_phrases = (
            humanize_list([n for n, _ in feature_contributions], max_items=3)
            if feature_contributions
            else []
        )
        if human_phrases:
            evidence.append("Main drivers: " + ", ".join(human_phrases) + ".")

        narrative = self._narrative(
            classification,
            enrichment,
            risk_score,
            human_phrases,
        )
        return narrative, evidence

    @staticmethod
    def _narrative(
        classification: ClassificationResult,
        enrichment: Optional[EnrichmentContext],
        risk_score: int,
        human_drivers: Optional[List[str]] = None,
    ) -> str:
        severity_label, response_timeframe = nca_severity(risk_score)
        parts: List[str] = []

        if classification.is_malicious:
            parts.append(
                f"This network flow has been classified as MALICIOUS "
                f"with {classification.malicious_probability:.0%} confidence "
                f"(risk score: {risk_score}/100, NCA severity: {severity_label})."
            )
            if classification.attack_type not in ("unknown", "benign"):
                parts.append(
                    f"The predicted attack type is " f"{classification.attack_type}."
                )
        else:
            parts.append(
                f"This network flow appears BENIGN "
                f"(risk score: {risk_score}/100, NCA severity: {severity_label}, "
                f"malicious probability: "
                f"{classification.malicious_probability:.0%})."
            )

        if human_drivers:
            parts.append(
                "Traffic pattern indicators: " + ", ".join(human_drivers) + "."
            )

        if enrichment:
            obs = enrichment.flow_anomalies + enrichment.threat_indicators
            if obs:
                parts.append("Notable observations: " + "; ".join(obs[:3]) + ".")

        _, action_desc, _ = recommended_action(risk_score)
        parts.append(f"NCA required response: {action_desc} [{response_timeframe}]")

        return " ".join(parts)
