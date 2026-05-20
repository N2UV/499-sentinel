from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional


@dataclass
class FeatureSchema:

    source_name: str
    numeric_columns: List[str] = field(default_factory=list)
    categorical_columns: List[str] = field(default_factory=list)
    expected_columns: List[str] = field(default_factory=list)
    sample_count: int = 0

    @classmethod
    def build(
        cls,
        source_name: str,
        *,
        numeric_columns: Iterable[str],
        categorical_columns: Iterable[str],
        sample_count: int = 0,
    ) -> "FeatureSchema":
        num = sorted({str(c) for c in numeric_columns})
        cat = sorted({str(c) for c in categorical_columns})
        union = sorted(set(num) | set(cat))
        return cls(
            source_name=source_name,
            numeric_columns=num,
            categorical_columns=cat,
            expected_columns=union,
            sample_count=int(sample_count),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_name": self.source_name,
            "numeric_columns": list(self.numeric_columns),
            "categorical_columns": list(self.categorical_columns),
            "expected_columns": list(self.expected_columns),
            "sample_count": self.sample_count,
        }

    @classmethod
    def from_dict(cls, payload: Dict[str, Any]) -> "FeatureSchema":
        return cls(
            source_name=str(payload.get("source_name", "")),
            numeric_columns=list(payload.get("numeric_columns") or []),
            categorical_columns=list(payload.get("categorical_columns") or []),
            expected_columns=list(payload.get("expected_columns") or []),
            sample_count=int(payload.get("sample_count") or 0),
        )

    def matched_columns(self, record_columns: Iterable[str]) -> List[str]:
        cols = {str(c) for c in record_columns}
        return [c for c in self.expected_columns if c in cols]

    def missing_columns(self, record_columns: Iterable[str]) -> List[str]:
        cols = {str(c) for c in record_columns}
        return [c for c in self.expected_columns if c not in cols]


def compatibility_score(
    schema: FeatureSchema,
    record_columns: Iterable[str],
    *,
    foreign_penalty_weight: float = 0.20,
) -> float:
    cols = {str(c) for c in record_columns}
    if not schema.expected_columns:
        return 0.0

    expected = set(schema.expected_columns)
    matched = expected & cols
    foreign = cols - expected

    coverage = len(matched) / max(len(expected), 1)
    foreign_ratio = min(len(foreign) / max(len(expected), 1), 1.0)

    score = coverage - foreign_penalty_weight * foreign_ratio
    return max(0.0, min(1.0, float(score)))


def explain_compatibility(
    schema: FeatureSchema,
    record_columns: Iterable[str],
) -> Dict[str, Any]:
    cols = {str(c) for c in record_columns}
    matched = schema.matched_columns(cols)
    missing = schema.missing_columns(cols)
    foreign = sorted(cols - set(schema.expected_columns))
    return {
        "source_name": schema.source_name,
        "score": compatibility_score(schema, cols),
        "matched_count": len(matched),
        "missing_count": len(missing),
        "foreign_count": len(foreign),
        "expected_count": len(schema.expected_columns),
        "matched_preview": matched[:8],
        "missing_preview": missing[:8],
        "foreign_preview": foreign[:8],
    }
