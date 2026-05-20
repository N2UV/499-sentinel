from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional

from .explanation import (
    attack_reliability_from,
    build_explanation,
    derive_analyst_signals,
    recommended_action_from,
)
from .ioc_enrichment import IOCEnricher
from .ioc_extraction import IndicatorCandidate, extract_indicator
from .router import Router, RoutingDecision
from .specialist_models import SpecialistModel, SpecialistPrediction

SecondOpinionCallback = Callable[[SpecialistModel, Mapping[str, Any]], float]


@dataclass
class UnifiedPrediction:

    source_model: str
    routing_confidence: float
    routing_reason: str
    routing_stage: str = "schema"
    routing_margin: float = 1.0
    routing_fallback_used: bool = False
    routing_top_candidates: List[Dict[str, Any]] = field(default_factory=list)

    verdict: str = "UNKNOWN"
    is_malicious: bool = False
    malicious_probability: float = 0.0
    risk_score: int = 0

    attack_type: Optional[str] = None
    attack_type_confidence: Optional[float] = None
    attack_reliability: str = "none"

    recommended_action: str = "MONITOR"
    explanation: str = ""
    explanation_mode: str = "detailed"
    enrichment: Dict[str, Any] = field(default_factory=dict)

    severity: str = "Informational"
    response_timeframe: str = ""
    threshold_used: float = 0.5
    threshold_mode: str = "default"

    risk_level: str = "Informational"
    confidence_level: str = "LOW"
    agreement_flag: str = "otx_unavailable"
    agreement_label: str = "OTX unavailable"
    distance_from_threshold: float = 0.0
    evidence_basis: str = "model_only"
    uncertainty_level: str = "high"

    routing_alternates: Dict[str, float] = field(default_factory=dict)

    _render_inputs: Dict[str, Any] = field(default_factory=dict, repr=False)

    def to_dict(self, *, mode: Optional[str] = None) -> Dict[str, Any]:
        effective_mode = (mode or self.explanation_mode or "detailed").lower()
        explanation = self.explanation
        if effective_mode != (self.explanation_mode or "detailed").lower():
            inputs = self._render_inputs or {}
            signals = inputs.get("signals")
            if signals is not None:
                explanation = build_explanation(
                    routing_info=inputs["routing_info"],
                    prediction=inputs["prediction"],
                    enrichment=inputs["enrichment"],
                    signals=signals,
                    recommended_action=self.recommended_action,
                    mode=effective_mode,
                )

        attack_block: Optional[Dict[str, Any]]
        if self.attack_type:
            attack_block = {
                "type": self.attack_type,
                "confidence": self.attack_type_confidence,
                "reliability": self.attack_reliability,
            }
        else:
            attack_block = None

        enrichment_payload = {
            "available": bool(self.enrichment.get("available", False)),
            "queried": bool(self.enrichment.get("queried", False)),
            "skipped": bool(self.enrichment.get("skipped", False)),
            "skip_reason": self.enrichment.get("skip_reason"),
            "indicator": self.enrichment.get("indicator"),
            "indicator_type": self.enrichment.get("indicator_type"),
            "source": self.enrichment.get("source"),
            "otx_reputation": self.enrichment.get("reputation", "unknown"),
            "confidence": self.enrichment.get("confidence"),
            "tags": list(self.enrichment.get("tags") or []),
            "mitre_techniques": list(self.enrichment.get("mitre_techniques") or []),
            "pulse_count": self.enrichment.get("pulse_count"),
            "error": self.enrichment.get("error"),
        }

        return {
            "routing": {
                "selected_model": self.source_model,
                "routing_confidence": round(float(self.routing_confidence), 4),
                "reason": self.routing_reason,
                "stage_reached": self.routing_stage,
                "fallback_used": bool(self.routing_fallback_used),
                "margin_vs_second_best": round(float(self.routing_margin), 4),
                "top_candidates": list(self.routing_top_candidates),
                "alternates": dict(self.routing_alternates),
            },
            "prediction": {
                "verdict": self.verdict,
                "probability": round(float(self.malicious_probability), 4),
                "threshold": round(float(self.threshold_used), 4),
                "threshold_mode": self.threshold_mode,
                "confidence_level": self.confidence_level,
                "distance_from_threshold": round(
                    float(self.distance_from_threshold), 4
                ),
            },
            "attack": attack_block,
            "enrichment": enrichment_payload,
            "analysis": {
                "risk_level": self.risk_level,
                "risk_score": int(self.risk_score),
                "severity": self.severity,
                "response_timeframe": self.response_timeframe,
                "recommended_action": self.recommended_action,
                "agreement": self.agreement_label,
                "agreement_flag": self.agreement_flag,
            },
            "explanation": explanation,
            "explanation_metadata": {
                "mode": effective_mode,
                "evidence_basis": self.evidence_basis,
                "uncertainty_level": self.uncertainty_level,
            },
        }


class RouterAnalystPipeline:

    def __init__(
        self,
        model_dir: str | Path = "models",
        *,
        router: Optional[Router] = None,
        ioc_enricher: Optional[IOCEnricher] = None,
        min_route_confidence: Optional[float] = None,
        ambiguity_margin: Optional[float] = None,
        manifest_filename: str = "router_manifest.json",
        explanation_mode: str = "detailed",
        allow_private_ip_enrichment: bool = False,
        multi_specialist_compare: bool = False,
        debug_otx: bool = False,
    ) -> None:
        if router is None:
            router = Router.from_manifest(
                model_dir,
                manifest_filename=manifest_filename,
                override_min_confidence=min_route_confidence,
                ambiguity_margin=ambiguity_margin,
            )
        self.router = router
        self.ioc_enricher = ioc_enricher or IOCEnricher()
        self.explanation_mode = str(explanation_mode or "detailed").lower()
        self.allow_private_ip_enrichment = bool(allow_private_ip_enrichment)
        self.multi_specialist_compare = bool(multi_specialist_compare)
        self.debug_otx = bool(debug_otx)

    def analyze(
        self,
        record: Mapping[str, Any],
        *,
        explanation_mode: Optional[str] = None,
    ) -> UnifiedPrediction:
        return self.analyze_batch([record], explanation_mode=explanation_mode)[0]

    def analyze_batch(
        self,
        records: Iterable[Mapping[str, Any]],
        *,
        explanation_mode: Optional[str] = None,
    ) -> List[UnifiedPrediction]:
        records = list(records)
        mode = (explanation_mode or self.explanation_mode).lower()
        second_opinion = (
            self._second_opinion_callback() if self.multi_specialist_compare else None
        )
        out: List[UnifiedPrediction] = []
        for rec in records:
            decision = self.router.route(rec, second_opinion=second_opinion)
            if not decision.matched or decision.source_model in (
                "none",
                "anomaly_fallback",
            ):
                out.append(self._fallback(rec, decision, mode=mode))
                continue
            specialist = self.router.get(decision.source_model)
            spec_pred = specialist.predict(rec)
            enrichment = self._maybe_enrich_otx(rec, spec_pred)
            out.append(self._fuse(rec, decision, spec_pred, enrichment, mode=mode))
        return out

    def _maybe_enrich_otx(
        self,
        record: Mapping[str, Any],
        spec_pred: SpecialistPrediction,
    ) -> Dict[str, Any]:
        candidate: IndicatorCandidate = extract_indicator(
            record,
            allow_private_ips=self.allow_private_ip_enrichment,
        )

        if not candidate.available:
            if self.debug_otx:
                print(
                    f"[otx] skipped: reason={candidate.skip_reason} "
                    f"candidates={len(candidate.all_candidates)}"
                )
            return {
                "available": False,
                "queried": False,
                "skipped": True,
                "skip_reason": candidate.skip_reason,
                "indicator": None,
                "indicator_type": None,
                "source": "skipped",
                "reputation": "unknown",
                "confidence": 0.0,
                "tags": [],
                "mitre_techniques": [],
                "pulse_count": None,
                "reason": candidate.reason,
                "candidates": candidate.all_candidates,
            }

        indicator = candidate.chosen_indicator or ""
        indicator_type = candidate.indicator_type or "unknown"

        ioc_key = (
            "ip"
            if indicator_type in ("public_ip", "private_ip")
            else "hash" if indicator_type.startswith("hash_") else indicator_type
        )
        attack_hint = spec_pred.attack_type if spec_pred.is_malicious else None
        try:
            enriched = self.ioc_enricher.enrich(
                indicator=indicator,
                ioc_type=ioc_key,
                attack_type=attack_hint,
            )
            payload = enriched.to_dict()
            provider = (payload.get("providers") or {}).get("otx") or {}
            live = bool(provider) and not bool(provider.get("mock", True))
            result = {
                "available": True,
                "queried": True,
                "skipped": False,
                "skip_reason": None,
                "indicator": indicator,
                "indicator_type": indicator_type,
                "source": "live" if live else "mock",
                "reputation": payload.get("reputation", "unknown"),
                "confidence": payload.get("confidence"),
                "tags": list(payload.get("tags") or []),
                "mitre_techniques": list(payload.get("mitre_techniques") or []),
                "pulse_count": provider.get("pulse_count"),
                "providers": payload.get("providers") or {},
                "candidates": candidate.all_candidates,
            }
            if self.debug_otx:
                print(
                    f"[otx] queried: indicator={indicator} type={indicator_type} "
                    f"source={result['source']} rep={result['reputation']} "
                    f"pulses={result['pulse_count']}"
                )
            return result
        except Exception as exc:
            if self.debug_otx:
                print(f"[otx] error: indicator={indicator} error={exc}")
            return {
                "available": False,
                "queried": True,
                "skipped": False,
                "skip_reason": None,
                "indicator": indicator,
                "indicator_type": indicator_type,
                "source": "error",
                "reputation": "unknown",
                "confidence": 0.0,
                "tags": [],
                "mitre_techniques": [],
                "pulse_count": None,
                "error": str(exc),
                "candidates": candidate.all_candidates,
            }

    def _fuse(
        self,
        record: Mapping[str, Any],
        decision: RoutingDecision,
        spec_pred: SpecialistPrediction,
        enrichment: Dict[str, Any],
        *,
        mode: str,
    ) -> UnifiedPrediction:
        p = float(spec_pred.malicious_probability)
        is_mal = bool(spec_pred.is_malicious)
        risk_score = int(spec_pred.risk_score)

        reputation = str((enrichment or {}).get("reputation") or "unknown").lower()
        queried = bool((enrichment or {}).get("queried", False))
        if queried and reputation in ("suspicious", "malicious") and is_mal:
            risk_score = min(100, risk_score + 5)
        if (
            queried
            and reputation in ("suspicious", "malicious")
            and not is_mal
            and p >= 0.40
        ):
            risk_score = min(100, risk_score + 10)

        signals = derive_analyst_signals(
            malicious_probability=p,
            threshold=spec_pred.threshold_used,
            is_malicious=is_mal,
            risk_score=risk_score,
            enrichment=enrichment,
            source_model=decision.source_model,
            fallback_used=bool(decision.fallback_used),
        )
        action = recommended_action_from(
            is_malicious=is_mal,
            signals=signals,
            malicious_probability=p,
        )

        if is_mal:
            verdict = "MALICIOUS" if p >= 0.65 else "INVESTIGATE"
        else:
            verdict = "LIKELY BENIGN"

        routing_info = {
            "selected_model": decision.source_model,
            "confidence": float(decision.routing_confidence),
            "reason": str(decision.reason),
            "stage_reached": str(decision.stage_reached),
            "margin_vs_second_best": float(decision.margin_vs_second_best),
            "top_candidates": list(decision.top_candidates),
        }
        prediction_payload = {
            "verdict": verdict,
            "probability": p,
            "threshold": float(spec_pred.threshold_used),
            "threshold_mode": str(spec_pred.threshold_mode),
            "attack_type": spec_pred.attack_type,
            "attack_type_confidence": spec_pred.attack_type_confidence,
        }
        explanation = build_explanation(
            routing_info=routing_info,
            prediction=prediction_payload,
            enrichment=enrichment,
            signals=signals,
            recommended_action=action,
            mode=mode,
        )

        return UnifiedPrediction(
            source_model=decision.source_model,
            routing_confidence=float(decision.routing_confidence),
            routing_reason=str(decision.reason),
            routing_stage=str(decision.stage_reached),
            routing_margin=float(decision.margin_vs_second_best),
            routing_fallback_used=bool(decision.fallback_used),
            routing_top_candidates=list(decision.top_candidates),
            verdict=verdict,
            is_malicious=bool(verdict == "MALICIOUS"),
            malicious_probability=p,
            risk_score=int(risk_score),
            attack_type=spec_pred.attack_type,
            attack_type_confidence=spec_pred.attack_type_confidence,
            attack_reliability=attack_reliability_from(
                spec_pred.attack_type,
                spec_pred.attack_type_confidence,
            ),
            recommended_action=action,
            explanation=explanation,
            explanation_mode=mode,
            enrichment=dict(enrichment or {}),
            severity=signals.severity,
            response_timeframe=signals.response_timeframe,
            threshold_used=float(spec_pred.threshold_used),
            threshold_mode=str(spec_pred.threshold_mode),
            risk_level=signals.risk_level,
            confidence_level=signals.confidence_level,
            agreement_flag=signals.agreement_flag,
            agreement_label=signals.agreement_label,
            distance_from_threshold=signals.distance_from_threshold,
            evidence_basis=signals.evidence_basis,
            uncertainty_level=signals.uncertainty_level,
            routing_alternates=dict(decision.alternates),
            _render_inputs={
                "routing_info": routing_info,
                "prediction": prediction_payload,
                "enrichment": enrichment,
                "signals": signals,
            },
        )

    def _fallback(
        self,
        record: Mapping[str, Any],
        decision: RoutingDecision,
        *,
        mode: str,
    ) -> UnifiedPrediction:

        candidate = extract_indicator(
            record,
            allow_private_ips=self.allow_private_ip_enrichment,
        )
        enrichment = {
            "available": False,
            "queried": False,
            "skipped": True,
            "skip_reason": candidate.skip_reason or "router did not match a specialist",
            "indicator": candidate.chosen_indicator,
            "indicator_type": candidate.indicator_type,
            "source": "skipped",
            "reputation": "unknown",
            "confidence": 0.0,
            "tags": [],
            "mitre_techniques": [],
            "pulse_count": None,
            "reason": candidate.reason,
            "candidates": candidate.all_candidates,
        }
        signals = derive_analyst_signals(
            malicious_probability=0.0,
            threshold=0.5,
            is_malicious=False,
            risk_score=0,
            enrichment=enrichment,
            source_model=decision.source_model,
            fallback_used=True,
        )
        routing_info = {
            "selected_model": decision.source_model,
            "confidence": float(decision.routing_confidence),
            "reason": str(decision.reason),
            "stage_reached": str(decision.stage_reached),
            "margin_vs_second_best": float(decision.margin_vs_second_best),
            "top_candidates": list(decision.top_candidates),
        }
        prediction_payload = {
            "verdict": "UNKNOWN",
            "probability": 0.0,
            "threshold": 0.5,
            "threshold_mode": "default",
            "attack_type": None,
            "attack_type_confidence": None,
        }
        action = (
            "MANUAL REVIEW"
            if decision.source_model == "anomaly_fallback"
            else "INVESTIGATE"
        )
        explanation = build_explanation(
            routing_info=routing_info,
            prediction=prediction_payload,
            enrichment=enrichment,
            signals=signals,
            recommended_action=action,
            mode=mode,
        )
        return UnifiedPrediction(
            source_model=decision.source_model,
            routing_confidence=float(decision.routing_confidence),
            routing_reason=str(decision.reason),
            routing_stage=str(decision.stage_reached),
            routing_margin=float(decision.margin_vs_second_best),
            routing_fallback_used=True,
            routing_top_candidates=list(decision.top_candidates),
            verdict="UNKNOWN",
            is_malicious=False,
            malicious_probability=0.0,
            risk_score=0,
            attack_type=None,
            attack_type_confidence=None,
            recommended_action=action,
            explanation=explanation,
            explanation_mode=mode,
            enrichment=enrichment,
            severity=signals.severity,
            response_timeframe=signals.response_timeframe,
            threshold_used=0.5,
            threshold_mode="default",
            risk_level=signals.risk_level,
            confidence_level=signals.confidence_level,
            agreement_flag=signals.agreement_flag,
            agreement_label=signals.agreement_label,
            distance_from_threshold=signals.distance_from_threshold,
            evidence_basis=signals.evidence_basis,
            uncertainty_level=signals.uncertainty_level,
            routing_alternates=dict(decision.alternates),
            _render_inputs={
                "routing_info": routing_info,
                "prediction": prediction_payload,
                "enrichment": enrichment,
                "signals": signals,
            },
        )

    def _second_opinion_callback(self) -> SecondOpinionCallback:

        def _callback(spec: SpecialistModel, record: Mapping[str, Any]) -> float:
            try:
                pred = spec.predict(record)
            except Exception:
                return 0.0
            thr = float(pred.threshold_used or 0.5)
            p = float(pred.malicious_probability)
            denom = max(thr, 1.0 - thr)
            return abs(p - thr) / max(denom, 1e-6)

        return _callback
