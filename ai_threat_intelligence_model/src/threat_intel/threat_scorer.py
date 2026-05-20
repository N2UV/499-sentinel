from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple

import pandas as pd

from .classifier import MalwareClassifier
from .normalized_schema import NormalizedRecord


@dataclass
class ScorerPrediction:

    verdict: str
    attack_type: Optional[str]
    attack_type_confidence: Optional[float]
    confidence: float
    risk_score_base: int
    feature_drivers: List[Tuple[str, float]]

    def to_dict(self) -> Dict[str, Any]:

        return {
            "verdict": self.verdict,
            "attack_type": self.attack_type,
            "attack_type_confidence": self.attack_type_confidence,
            "confidence": round(self.confidence, 4),
            "risk_score_base": self.risk_score_base,
        }


class ThreatScorer:

    def __init__(self, classifier: MalwareClassifier) -> None:
        self._clf = classifier

    @classmethod
    def load(cls, model_dir: str = "models") -> "ThreatScorer":
        return cls(MalwareClassifier(model_dir=model_dir))

    def predict(
        self,
        record: NormalizedRecord | Mapping[str, Any],
    ) -> ScorerPrediction:
        return self.predict_batch([record])[0]

    def predict_batch(
        self,
        records: List[NormalizedRecord | Mapping[str, Any]],
    ) -> List[ScorerPrediction]:
        if not records:
            return []

        payloads = [self._to_payload(r) for r in records]
        df = pd.DataFrame(payloads)

        classifications = self._clf.classify(df)
        contribs = self._clf.feature_contributions(df)

        out: List[ScorerPrediction] = []
        for clf, driver_list in zip(classifications, contribs):
            out.append(
                ScorerPrediction(
                    verdict="malicious" if clf.is_malicious else "benign",
                    attack_type=(
                        clf.attack_type
                        if clf.is_malicious and clf.attack_type not in (None, "benign")
                        else None
                    ),
                    attack_type_confidence=clf.attack_type_confidence,
                    confidence=float(clf.malicious_probability),
                    risk_score_base=int(round(clf.malicious_probability * 100)),
                    feature_drivers=list(driver_list or []),
                )
            )
        return out

    @property
    def expected_features(self) -> List[str]:
        return self._clf.expected_features

    @staticmethod
    def _to_payload(
        record: NormalizedRecord | Mapping[str, Any],
    ) -> Dict[str, Any]:
        if isinstance(record, NormalizedRecord):
            return record.scorer_payload()
        if isinstance(record, Mapping):

            if "network_features" in record or "context_features" in record:
                out: Dict[str, Any] = {}
                out.update(record.get("network_features") or {})
                out.update(record.get("context_features") or {})
                return out
            return dict(record)
        raise TypeError(
            "ThreatScorer.predict expects a NormalizedRecord or a mapping, "
            f"got {type(record).__name__}"
        )
