from __future__ import annotations

import json
from typing import Any, Dict, List

from .explainer import recommended_action
from .risk_tiers import risk_tier
from .schema import AnalysisResult, ClassificationResult
from .scorer import nca_severity


class OutputFormatter:

    @staticmethod
    def format(
        classification: ClassificationResult,
        risk_score: int,
        evidence: List[str],
        explanation: str,
    ) -> AnalysisResult:
        action_verb, _, _ = recommended_action(risk_score)
        severity_label, response_timeframe = nca_severity(risk_score)
        tier = risk_tier(risk_score)

        return AnalysisResult(
            is_malicious=classification.is_malicious,
            attack_type=(
                classification.attack_type if classification.is_malicious else "none"
            ),
            risk_score=risk_score,
            risk_label=tier,
            severity=severity_label,
            response_timeframe=response_timeframe,
            confidence=round(classification.malicious_probability, 4),
            evidence=evidence,
            explanation=explanation,
            recommended_action=action_verb,
            attack_type_confidence=classification.attack_type_confidence,
        )

    @staticmethod
    def to_json(result: AnalysisResult, indent: int = 2) -> str:
        return result.to_json(indent=indent)

    @staticmethod
    def batch_to_dicts(results: List[AnalysisResult]) -> List[Dict[str, Any]]:
        return [r.to_dict() for r in results]

    @staticmethod
    def batch_to_json(results: List[AnalysisResult], indent: int = 2) -> str:
        return json.dumps(
            [r.to_dict() for r in results],
            indent=indent,
        )
