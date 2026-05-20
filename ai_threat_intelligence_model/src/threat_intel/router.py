from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional

from .feature_schema import FeatureSchema, compatibility_score, explain_compatibility
from .specialist_models import SpecialistModel


@dataclass
class RoutingDecision:

    source_model: str
    routing_confidence: float
    reason: str
    matched: bool
    stage_reached: str = "explicit"

    fallback_used: bool = False
    margin_vs_second_best: float = 1.0
    alternates: Dict[str, float] = field(default_factory=dict)
    top_candidates: List[Dict[str, Any]] = field(default_factory=list)
    diagnostics: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


SecondOpinionFn = Callable[[SpecialistModel, Mapping[str, Any]], float]

_KNOWN_SOURCE_KEYS = ("source", "source_name", "source_dataset", "_source")


class Router:

    def __init__(
        self,
        specialists: Iterable[SpecialistModel],
        *,
        min_route_confidence: float = 0.5,
        ambiguity_margin: float = 0.15,
    ) -> None:
        self.specialists: Dict[str, SpecialistModel] = {s.name: s for s in specialists}
        self.min_route_confidence = float(min_route_confidence)
        self.ambiguity_margin = float(ambiguity_margin)

    @classmethod
    def from_manifest(
        cls,
        model_dir: str | Path,
        *,
        manifest_filename: str = "router_manifest.json",
        override_min_confidence: Optional[float] = None,
        ambiguity_margin: Optional[float] = None,
    ) -> "Router":
        model_dir = Path(model_dir)
        manifest_path = model_dir / manifest_filename
        if not manifest_path.exists():
            raise FileNotFoundError(
                f"router_manifest.json not found at {manifest_path}.  Run "
                "train_with_real_data.py to train and register specialists."
            )
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        specialists: List[SpecialistModel] = []
        for entry in manifest.get("specialists") or []:
            try:
                specialists.append(
                    SpecialistModel.load(model_dir, manifest_entry=entry)
                )
            except Exception as exc:
                print(
                    f"[router] failed to load specialist '{entry.get('name')}': {exc}"
                )
        min_conf = (
            override_min_confidence
            if override_min_confidence is not None
            else float(manifest.get("min_route_confidence", 0.5))
        )
        ambig = (
            ambiguity_margin
            if ambiguity_margin is not None
            else float(manifest.get("ambiguity_margin", 0.15))
        )
        return cls(specialists, min_route_confidence=min_conf, ambiguity_margin=ambig)

    @property
    def known_sources(self) -> List[str]:
        return sorted(self.specialists.keys())

    def score(self, record: Mapping[str, Any]) -> Dict[str, float]:
        cols = self._record_columns(record)
        return {
            name: compatibility_score(spec.schema, cols)
            for name, spec in self.specialists.items()
        }

    def feature_coverage(self, record: Mapping[str, Any]) -> Dict[str, float]:
        cols = set(self._record_columns(record))
        out: Dict[str, float] = {}
        for name, spec in self.specialists.items():
            expected = spec.schema.expected_columns
            if not expected:
                out[name] = 0.0
                continue
            matched = sum(1 for c in expected if c in cols)
            out[name] = matched / max(len(expected), 1)
        return out

    def explain_route(self, record: Mapping[str, Any]) -> List[Dict[str, Any]]:
        cols = self._record_columns(record)
        return sorted(
            (
                explain_compatibility(spec.schema, cols)
                for spec in self.specialists.values()
            ),
            key=lambda d: d["score"],
            reverse=True,
        )

    def route(
        self,
        record: Mapping[str, Any],
        *,
        explicit_source: Optional[str] = None,
        second_opinion: Optional[SecondOpinionFn] = None,
    ) -> RoutingDecision:
        if not self.specialists:
            return RoutingDecision(
                source_model="none",
                routing_confidence=0.0,
                reason="no specialists registered with the router",
                matched=False,
                stage_reached="anomaly_fallback",
                fallback_used=True,
                margin_vs_second_best=0.0,
                alternates={},
                top_candidates=[],
                diagnostics=[],
            )

        explicit = explicit_source or self._extract_source_metadata(record)
        if explicit and explicit in self.specialists:
            return RoutingDecision(
                source_model=explicit,
                routing_confidence=1.0,
                reason="explicit source metadata",
                matched=True,
                stage_reached="explicit",
                fallback_used=False,
                margin_vs_second_best=1.0,
                alternates={explicit: 1.0},
                top_candidates=[
                    {
                        "model": explicit,
                        "schema_score": 1.0,
                        "feature_coverage": self.feature_coverage(record).get(
                            explicit, 0.0
                        ),
                    }
                ],
            )

        schema_scores = self.score(record)
        coverage_scores = self.feature_coverage(record)
        ranked = sorted(schema_scores.items(), key=lambda kv: kv[1], reverse=True)
        top_name, top_score = ranked[0]
        second_score = ranked[1][1] if len(ranked) > 1 else 0.0
        margin = float(top_score - second_score)

        diagnostics = self.explain_route(record)
        top_candidates_payload = [
            {
                "model": name,
                "schema_score": round(float(score), 4),
                "feature_coverage": round(float(coverage_scores.get(name, 0.0)), 4),
            }
            for name, score in ranked[:3]
        ]

        if top_score >= self.min_route_confidence and margin >= self.ambiguity_margin:
            return RoutingDecision(
                source_model=top_name,
                routing_confidence=float(top_score),
                reason=(
                    f"schema-compatibility match ({top_score:.2%}) "
                    f"with {margin:.2%} margin over runner-up"
                ),
                matched=True,
                stage_reached="schema",
                fallback_used=False,
                margin_vs_second_best=round(margin, 4),
                alternates=dict(ranked),
                top_candidates=top_candidates_payload,
                diagnostics=diagnostics,
            )

        if top_score >= self.min_route_confidence and margin < self.ambiguity_margin:
            cov_ranked = sorted(
                coverage_scores.items(),
                key=lambda kv: kv[1],
                reverse=True,
            )
            cov_top_name, cov_top_score = cov_ranked[0]
            cov_margin = cov_top_score - (
                cov_ranked[1][1] if len(cov_ranked) > 1 else 0.0
            )

            if cov_top_score >= 0.5:

                base_conf = float(min(top_score, cov_top_score))
                return RoutingDecision(
                    source_model=cov_top_name,
                    routing_confidence=round(base_conf * 0.85, 4),
                    reason=(
                        f"schema scores near-tied (top={top_score:.2%}, "
                        f"margin={margin:.2%}); feature coverage "
                        f"{cov_top_score:.2%} broke the tie "
                        "(confidence discounted for ambiguity)"
                    ),
                    matched=True,
                    stage_reached="feature_coverage",
                    fallback_used=False,
                    margin_vs_second_best=round(float(cov_margin), 4),
                    alternates=dict(ranked),
                    top_candidates=top_candidates_payload,
                    diagnostics=diagnostics,
                )

        if (
            second_opinion is not None
            and top_score > 0
            and len(ranked) >= 2
            and ranked[1][1] > 0
        ):
            top2 = ranked[:2]
            scored_ops: List[Dict[str, Any]] = []
            for name, schema_score in top2:
                spec = self.specialists.get(name)
                if spec is None:
                    continue
                try:
                    decisiveness = float(second_opinion(spec, record))
                except Exception:
                    decisiveness = 0.0
                scored_ops.append(
                    {
                        "model": name,
                        "schema_score": round(float(schema_score), 4),
                        "feature_coverage": round(
                            float(coverage_scores.get(name, 0.0)), 4
                        ),
                        "prediction_confidence": round(decisiveness, 4),
                    }
                )
            if scored_ops:
                scored_ops.sort(key=lambda r: r["prediction_confidence"], reverse=True)
                best = scored_ops[0]
                runner_up = scored_ops[1] if len(scored_ops) > 1 else None
                op_margin = best["prediction_confidence"] - (
                    runner_up["prediction_confidence"] if runner_up else 0.0
                )

                return RoutingDecision(
                    source_model=best["model"],
                    routing_confidence=round(float(best["schema_score"]) * 0.75, 4),
                    reason=(
                        f"second-opinion scored top-2 specialists; "
                        f"'{best['model']}' was more decisive "
                        f"(|P-thr|={best['prediction_confidence']:.2f}"
                        + (
                            f" vs {runner_up['prediction_confidence']:.2f}"
                            if runner_up
                            else ""
                        )
                        + "; confidence discounted for two-stage ambiguity)"
                    ),
                    matched=True,
                    stage_reached="prediction_confidence",
                    fallback_used=False,
                    margin_vs_second_best=round(float(op_margin), 4),
                    alternates=dict(ranked),
                    top_candidates=scored_ops,
                    diagnostics=diagnostics,
                )

        return RoutingDecision(
            source_model="anomaly_fallback",
            routing_confidence=float(top_score),
            reason=(
                f"no specialist cleared the routing gate "
                f"(top schema score {top_score:.2%} < threshold "
                f"{self.min_route_confidence:.2%}); routed to anomaly review"
            ),
            matched=False,
            stage_reached="anomaly_fallback",
            fallback_used=True,
            margin_vs_second_best=round(margin, 4),
            alternates=dict(ranked),
            top_candidates=top_candidates_payload,
            diagnostics=diagnostics,
        )

    def get(self, name: str) -> SpecialistModel:
        return self.specialists[name]

    @staticmethod
    def _extract_source_metadata(record: Mapping[str, Any]) -> Optional[str]:
        for key in _KNOWN_SOURCE_KEYS:
            if key in record and record[key] not in (None, ""):
                return str(record[key]).strip().lower()
        return None

    @staticmethod
    def _record_columns(record: Mapping[str, Any]) -> List[str]:
        try:
            import pandas as pd

            return [
                str(k)
                for k, v in record.items()
                if k not in _KNOWN_SOURCE_KEYS and not pd.isna(v)
            ]
        except Exception:
            return [
                str(k)
                for k, v in record.items()
                if k not in _KNOWN_SOURCE_KEYS and v not in (None, "")
            ]
