from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Optional

from .decision import decide
from .enrichment import ThreatEnricher
from .explainer import ThreatExplainer
from .feature_meaning import humanize_list
from .formatter import OutputFormatter
from .ioc_enrichment import IOCEnricher, mitre_map_for
from .ioc_extraction import extract_indicator
from .normalized_schema import NormalizedRecord
from .result_store import ResultStore
from .risk_tiers import risk_tier, compose_risk_score
from .schema import AnalysisResult, ClassificationResult
from .scorer import nca_severity
from .threat_scorer import ScorerPrediction, ThreatScorer
from .unified_normalizer import normalize_input


class IntelAssistantPipeline:

    def __init__(
        self,
        model_dir: str = "models",
        *,
        scorer: Optional[ThreatScorer] = None,
        flow_enricher: Optional[ThreatEnricher] = None,
        ioc_enricher: Optional[IOCEnricher] = None,
        explainer: Optional[ThreatExplainer] = None,
        formatter: Optional[OutputFormatter] = None,
        result_store: Optional[ResultStore] = None,
        auto_persist: bool = False,
    ) -> None:
        self.scorer = scorer or ThreatScorer.load(model_dir=model_dir)
        self.flow_enricher = flow_enricher or ThreatEnricher()
        self.ioc_enricher = ioc_enricher or IOCEnricher()
        self.explainer = explainer or ThreatExplainer()
        self.formatter = formatter or OutputFormatter()
        self.result_store = result_store or ResultStore()
        self.auto_persist = bool(auto_persist)

    def analyze(
        self,
        raw: Mapping[str, Any],
        *,
        source: Optional[str] = None,
    ) -> AnalysisResult:
        return self.analyze_batch([raw], source=source)[0]

    def analyze_batch(
        self,
        raw_items: Iterable[Mapping[str, Any]],
        *,
        source: Optional[str] = None,
    ) -> List[AnalysisResult]:
        raw_list = list(raw_items)
        if not raw_list:
            return []

        normalized = [normalize_input(r, source=source) for r in raw_list]

        predictions = self.scorer.predict_batch(normalized)

        results: List[AnalysisResult] = []
        for record, prediction in zip(normalized, predictions):

            flow_ctx = self.flow_enricher.enrich(record.raw)

            self._maybe_enrich_ioc(record, prediction)

            ioc_conf = float(record.enrichment.get("confidence") or 0.0)
            flow_signal_count = len(flow_ctx.flow_anomalies) + len(
                flow_ctx.threat_indicators
            )
            final_score = compose_risk_score(
                malicious_probability=prediction.confidence,
                flow_signal_count=flow_signal_count,
                enrichment_confidence=ioc_conf,
            )
            final_tier = risk_tier(final_score)

            classification = _to_classification_result(prediction)
            narrative, evidence = self.explainer.explain(
                classification=classification,
                enrichment=flow_ctx,
                risk_score=final_score,
                feature_contributions=prediction.feature_drivers,
            )

            evidence.extend(_ioc_evidence(record.enrichment))

            analyst = decide(
                risk_score=final_score,
                ml_is_malicious=classification.is_malicious,
                ml_confidence=classification.malicious_probability,
                enrichment_reputation=str(
                    record.enrichment.get("reputation") or "unknown"
                ),
            )

            severity_label, response_timeframe = nca_severity(final_score)
            base_result = self.formatter.format(
                classification,
                final_score,
                evidence,
                narrative,
            )
            final_result = AnalysisResult(
                is_malicious=base_result.is_malicious,
                attack_type=base_result.attack_type,
                risk_score=base_result.risk_score,
                risk_label=final_tier,
                severity=severity_label,
                response_timeframe=response_timeframe,
                confidence=base_result.confidence,
                evidence=base_result.evidence,
                explanation=base_result.explanation + " " + analyst.rationale,
                recommended_action=analyst.recommended_action,
                verdict=analyst.verdict,
                attack_type_confidence=base_result.attack_type_confidence,
                source=record.source,
                indicator=record.indicator,
                timestamp=record.timestamp,
                mitre_tactics=list(record.enrichment.get("mitre_tactics") or []),
                mitre_techniques=list(record.enrichment.get("mitre_techniques") or []),
                enrichment=dict(record.enrichment),
            )
            results.append(final_result)

        if self.auto_persist:
            self.result_store.save_batch(results)

        return results

    def _maybe_enrich_ioc(
        self,
        record: NormalizedRecord,
        prediction: ScorerPrediction,
    ) -> None:
        candidate = extract_indicator(record.raw or {}, allow_private_ips=False)
        attack_type = prediction.attack_type
        mitre = mitre_map_for(attack_type)
        base_payload: Dict[str, Any] = {
            "available": False,
            "queried": False,
            "skipped": True,
            "skip_reason": candidate.skip_reason or "no_indicator_in_record",
            "indicator": None,
            "indicator_type": None,
            "source": "skipped",
            "reputation": "unknown",
            "confidence": 0.0,
            "tags": [],
            "mitre_tactics": list(mitre["tactics"]),
            "mitre_techniques": list(mitre["techniques"]),
            "pulse_count": None,
            "error": None,
            "notes": [],
        }

        if not candidate.available:
            record.enrichment = base_payload
            return

        indicator = candidate.chosen_indicator or ""
        indicator_type = candidate.indicator_type or "unknown"
        ioc_key = (
            "ip"
            if indicator_type in ("public_ip", "private_ip")
            else "hash" if indicator_type.startswith("hash_") else indicator_type
        )
        try:
            enriched = self.ioc_enricher.enrich(
                indicator=indicator,
                ioc_type=ioc_key,
                attack_type=attack_type,
            )
            payload = enriched.to_dict()
        except Exception as exc:
            record.enrichment = {
                **base_payload,
                "queried": True,
                "skipped": False,
                "skip_reason": None,
                "indicator": indicator,
                "indicator_type": indicator_type,
                "source": "error",
                "error": str(exc),
            }
            return

        provider = (payload.get("providers") or {}).get("otx") or {}
        prov_src = str(provider.get("source") or "").strip().lower()
        is_mock = bool(provider.get("mock", True))
        is_live = prov_src == "live" and not is_mock
        src_top = prov_src if prov_src else ("live" if is_live else "mock")
        record.enrichment = {
            "available": is_live,
            "queried": is_live or prov_src == "error",
            "skipped": False,
            "skip_reason": None,
            "indicator": indicator,
            "indicator_type": indicator_type,
            "source": src_top,
            "reputation": payload.get("reputation", "unknown"),
            "confidence": payload.get("confidence"),
            "tags": list(payload.get("tags") or []),
            "mitre_tactics": list(payload.get("mitre_tactics") or mitre["tactics"]),
            "mitre_techniques": list(
                payload.get("mitre_techniques") or mitre["techniques"]
            ),
            "pulse_count": provider.get("pulse_count"),
            "providers": payload.get("providers") or {},
            "error": provider.get("error"),
            "notes": list(payload.get("notes") or []),
        }


def _to_classification_result(pred: ScorerPrediction) -> ClassificationResult:
    return ClassificationResult(
        is_malicious=(pred.verdict == "malicious"),
        malicious_probability=float(pred.confidence),
        attack_type=pred.attack_type or "unknown",
        attack_type_confidence=pred.attack_type_confidence,
    )


def _ioc_evidence(enrichment: Dict[str, Any]) -> List[str]:
    if not enrichment:
        return []
    out: List[str] = []
    rep = str(enrichment.get("reputation") or "unknown")
    conf = float(enrichment.get("confidence") or 0.0)
    if rep != "unknown":
        out.append(f"Threat-intel reputation: {rep} ({conf:.0%} aggregated)")
    tags = enrichment.get("tags") or []
    if tags:
        out.append("Threat-intel tags: " + ", ".join(tags[:5]))
    techniques = enrichment.get("mitre_techniques") or []
    if techniques:
        out.append("Possible MITRE techniques: " + ", ".join(techniques[:3]))
    notes = enrichment.get("notes") or []
    for note in notes[:1]:
        out.append(str(note))
    return out
