from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass
class AnalystDecision:

    verdict: str
    recommended_action: str
    rationale: str


def decide(
    *,
    risk_score: int,
    ml_is_malicious: bool,
    ml_confidence: float,
    enrichment_reputation: str = "unknown",
) -> AnalystDecision:
    score = int(max(0, min(100, risk_score)))

    if score >= 80:
        verdict = "MALICIOUS"
        action = "BLOCK"
        rationale = "High risk score with strong ML confidence" + (
            " and corroborating threat-intel evidence."
            if enrichment_reputation in ("malicious", "suspicious")
            else "."
        )
    elif score >= 50:
        verdict = "INVESTIGATE"
        action = "CONTAIN" if enrichment_reputation == "malicious" else "INVESTIGATE"
        rationale = (
            "Elevated risk score; ML flagged the flow as "
            f"{'malicious' if ml_is_malicious else 'possibly benign'} "
            f"(confidence {ml_confidence:.0%}). Manual triage required."
        )
    else:
        verdict = "LIKELY BENIGN"

        if enrichment_reputation in ("malicious", "suspicious"):
            action = "MONITOR"
            rationale = (
                "Model confidence is low, but external threat intel reports "
                "this indicator as suspicious — add to watchlist."
            )
        else:
            action = "NO ACTION"
            rationale = (
                f"Risk score {score}/100 is within the benign band and no "
                "corroborating threat intel was found."
            )

    return AnalystDecision(
        verdict=verdict,
        recommended_action=action,
        rationale=rationale,
    )
