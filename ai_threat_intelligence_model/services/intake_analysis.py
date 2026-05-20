from __future__ import annotations

import logging
import os
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

from threat_intel.decision import decide
from threat_intel.intel_assistant import IntelAssistantPipeline, _ioc_evidence
from threat_intel.schema import AnalysisResult, ClassificationResult
from threat_intel.risk_tiers import compose_risk_score, risk_tier
from threat_intel.scorer import nca_severity
from threat_intel.unified_normalizer import normalize_input
from threat_intel.threat_scorer import ScorerPrediction

_LOGGER = logging.getLogger(__name__)

_VALID_INPUT_TYPES = frozenset(
    {
        "network_flow",
        "web_request",
        "suspicious_ip",
        "suspicious_domain",
        "suspicious_url",
        "dns_query",
        "generic_intake",
    }
)

_SQLI_PATTERNS = re.compile(
    r"(\bor\b\s*1\s*=\s*1|union\s+select|benchmark\s*\(|sleep\s*\(|"
    r"or\s+'1'\s*=\s*'1|';\s*--)",
    re.IGNORECASE,
)


def _debug_enabled() -> bool:
    return os.getenv("SENTINEL_INTAKE_DEBUG", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )


def _log_debug(msg: str, extra: Optional[Dict[str, Any]] = None) -> None:
    if not _debug_enabled():
        return
    if extra:
        _LOGGER.info("%s | %s", msg, extra)
    else:
        _LOGGER.info("%s", msg)


def infer_input_type(features: Mapping[str, Any], declared: str) -> str:
    d = (declared or "").strip().lower()
    if d in _VALID_INPUT_TYPES:
        return d
    keys = {str(k).lower() for k in features.keys()}
    if "query" in keys and "qtype" in keys:
        return "dns_query"
    if "method" in keys and ("host" in keys or "url" in keys):
        return "web_request"
    it = str(features.get("indicator_type") or "").strip().lower()
    if it == "ip":
        return "suspicious_ip"
    if it == "domain":
        if "url" in keys:
            return "suspicious_url"
        return "suspicious_domain"
    if it == "url":
        return "suspicious_url"
    if any(
        k in keys
        for k in (
            "flow_duration",
            "duration_ms",
            "packets",
            "bytes_out",
            "dst_port",
            "dst_ip",
            "src_ip",
        )
    ):
        return "network_flow"
    return "generic_intake"


def apply_unsw_feature_aliases(features: Mapping[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = dict(features)
    if "dur" not in out and "flow_duration" in features:
        fd = float(features["flow_duration"])

        out["dur"] = fd / 1000.0 if fd > 500 else fd
    if "duration_ms" in features and "dur" not in out:
        out["dur"] = float(features["duration_ms"]) / 1000.0
    if "spkts" not in out and "packets" in features:
        pk = int(float(features["packets"]))
        out["spkts"] = max(1, pk // 2)
        out["dpkts"] = max(1, pk - out["spkts"])
    if "sbytes" not in out and "bytes_out" in features:
        out["sbytes"] = float(features["bytes_out"])
    if "dbytes" not in out and "bytes_in" in features:
        out["dbytes"] = float(features["bytes_in"])
    dur = out.get("dur")
    spkts = out.get("spkts")
    dpkts = out.get("dpkts")
    if "rate" not in out and dur and float(dur) > 0 and spkts is not None:
        try:
            out["rate"] = (float(spkts) + float(dpkts or 0)) / float(dur)
        except (TypeError, ValueError):
            pass
    return out


def flow_feature_completeness(
    merged_features: Mapping[str, Any],
    expected_columns: List[str],
) -> Tuple[float, int, int, List[str]]:
    present = 0
    missing_names: List[str] = []
    for col in expected_columns:
        v = merged_features.get(col)
        if v is None or v == "":
            missing_names.append(col)
            continue
        try:
            float(v)
        except (TypeError, ValueError):
            missing_names.append(col)
            continue
        if isinstance(v, float) and v != v:
            missing_names.append(col)
            continue
        present += 1
    n = len(expected_columns) or 1
    ratio = present / float(n)
    return ratio, present, len(missing_names), missing_names


def _heuristic_classification(
    input_type: str,
    features: Mapping[str, Any],
) -> Tuple[str, float, float, List[str], str]:
    f = {str(k).lower(): v for k, v in features.items()}
    evidence: List[str] = []

    if input_type == "web_request":
        ua = str(f.get("user_agent") or "").lower()
        url = str(f.get("url") or "")
        if "sqlmap" in ua:
            evidence.append("user_agent matches automated SQL tooling (sqlmap)")
        if _SQLI_PATTERNS.search(url):
            evidence.append("URL contains SQL-injection style patterns")
        if evidence:
            return "sql_injection", 0.86, 0.9, evidence, "heuristic_intake"
        evidence.append("web request without strong SQLi signals — manual review")
        return "web_attack", 0.62, 0.55, evidence, "heuristic_intake"

    if input_type == "suspicious_url":
        url = str(f.get("url") or "").lower()
        host = str(f.get("host") or f.get("indicator") or "").lower()
        has_https = f.get("has_https")
        https_off = (
            has_https is False or has_https == "false" or url.startswith("http://")
        )
        phish_hint = any(
            w in url or w in host
            for w in (
                "login",
                "signin",
                "verify",
                "secure-",
                "update",
                "wallet",
                "bank",
            )
        )
        if phish_hint and https_off:
            evidence.append(
                "credential-themed host/URL with plain HTTP — phishing-style indicators"
            )
            return "phishing", 0.84, 0.88, evidence, "heuristic_intake"
        evidence.append("suspicious URL — corroborate with intel and user report")
        return "phishing", 0.72, 0.65, evidence, "heuristic_intake"

    if input_type == "suspicious_domain":
        evidence.append("domain IOC submitted without flow statistics")
        return "suspicious_domain", 0.68, 0.6, evidence, "heuristic_intake"

    if input_type == "suspicious_ip":
        evidence.append("IP indicator intake — reputation from OTX when available")
        return "suspicious_ip", 0.58, 0.5, evidence, "rules_plus_otx"

    if input_type == "dns_query":
        q = str(f.get("query") or "").lower()
        ctx = str(f.get("context") or "").lower()
        benign_hint = "cdn." in q or "normal" in ctx or "asset" in ctx
        if benign_hint:
            evidence.append("DNS query matches routine asset / CDN lookup context")
            return "benign_dns", 0.15, 0.75, evidence, "heuristic_intake"
        evidence.append(
            "DNS query — insufficient context for automatic malicious label"
        )
        return "suspicious_activity", 0.42, 0.38, evidence, "heuristic_intake"

    if input_type == "generic_intake":
        evidence.append(
            "Generic telemetry — no declared intake channel; bounded heuristic triage only"
        )
        return "suspicious_activity", 0.52, 0.35, evidence, "heuristic_intake"

    if input_type == "network_flow":
        evidence.append(
            "Flow-style fields present but too few UNSW-NB15 statistics for the "
            "trained multiclass model — using bounded heuristic triage instead of imputed flow scores"
        )
        return "unclassified", 0.52, 0.4, evidence, "fallback_uncertain"

    evidence.append("generic intake — no specific heuristic")
    return "unclassified", 0.5, 0.3, evidence, "heuristic_intake"


def _build_analysis_from_prediction(
    assistant: IntelAssistantPipeline,
    raw_record: Dict[str, Any],
    prediction: ScorerPrediction,
    *,
    pre_evidence: List[str],
    explanation_prefix: str,
    model_used: str,
) -> AnalysisResult:
    normalized = normalize_input(raw_record, source=model_used)
    assistant._maybe_enrich_ioc(normalized, prediction)

    flow_ctx = assistant.flow_enricher.enrich(normalized.raw)
    ioc_conf = float(normalized.enrichment.get("confidence") or 0.0)
    flow_signal_count = len(flow_ctx.flow_anomalies) + len(flow_ctx.threat_indicators)
    final_score = compose_risk_score(
        malicious_probability=prediction.confidence,
        flow_signal_count=flow_signal_count,
        enrichment_confidence=ioc_conf,
    )

    classification = ClassificationResult(
        is_malicious=(prediction.verdict == "malicious"),
        malicious_probability=float(prediction.confidence),
        attack_type=prediction.attack_type or "unknown",
        attack_type_confidence=prediction.attack_type_confidence,
    )

    narrative, ev_list = assistant.explainer.explain(
        classification=classification,
        enrichment=flow_ctx,
        risk_score=final_score,
        feature_contributions=prediction.feature_drivers or [],
    )
    evidence = list(pre_evidence) + list(ev_list)
    evidence.extend(_ioc_evidence(normalized.enrichment))

    analyst = decide(
        risk_score=final_score,
        ml_is_malicious=classification.is_malicious,
        ml_confidence=classification.malicious_probability,
        enrichment_reputation=str(normalized.enrichment.get("reputation") or "unknown"),
    )

    severity_label, response_timeframe = nca_severity(final_score)
    tier = risk_tier(final_score)

    display_attack = str(prediction.attack_type or "unknown")

    explanation = (
        explanation_prefix.strip() + " " + (narrative or "") + " " + analyst.rationale
    ).strip()

    return AnalysisResult(
        is_malicious=bool(classification.is_malicious),
        attack_type=display_attack,
        risk_score=int(max(0, min(100, final_score))),
        risk_label=tier,
        severity=severity_label,
        response_timeframe=response_timeframe,
        confidence=round(float(prediction.confidence), 4),
        evidence=evidence,
        explanation=explanation,
        recommended_action=analyst.recommended_action,
        verdict=analyst.verdict,
        attack_type_confidence=prediction.attack_type_confidence,
        source=model_used,
        indicator=str(normalized.indicator or normalized.raw.get("indicator") or ""),
        timestamp=normalized.timestamp,
        mitre_tactics=list(normalized.enrichment.get("mitre_tactics") or []),
        mitre_techniques=list(normalized.enrichment.get("mitre_techniques") or []),
        enrichment=dict(normalized.enrichment),
    )


def heuristic_intake_analysis(
    assistant: IntelAssistantPipeline,
    input_type: str,
    features: Mapping[str, Any],
    *,
    source: str,
    feature_completeness: float,
    missing_feature_count: int,
    model_used: str = "heuristic_intake",
) -> AnalysisResult:
    atk_type, mal_p, atk_conf, ev, basis = _heuristic_classification(
        input_type, features
    )
    verdict = "malicious" if mal_p >= 0.5 else "benign"
    pred = ScorerPrediction(
        verdict=verdict,
        attack_type=atk_type,
        attack_type_confidence=float(atk_conf),
        confidence=float(mal_p),
        risk_score_base=int(round(mal_p * 100)),
        feature_drivers=[],
    )
    raw_record = dict(features)
    prefix = (
        f"This record was handled as {input_type.replace('_', ' ')} intake. "
        f"The UNSW-NB15 flow classifier was not used because this payload is not "
        f"a full native flow feature vector "
        f"(feature coverage {feature_completeness:.0%} of trained columns; "
        f"{missing_feature_count} columns absent). "
        f"Sentinel applied rule-assisted intake logic ({basis}). "
    )
    return _build_analysis_from_prediction(
        assistant,
        raw_record,
        pred,
        pre_evidence=ev,
        explanation_prefix=prefix,
        model_used=model_used,
    )


def run_intake_analysis(
    input_data: Mapping[str, Any],
    features: Mapping[str, Any],
    assistant: IntelAssistantPipeline,
) -> Tuple[AnalysisResult, Dict[str, Any]]:
    source = str(input_data.get("source") or "manual_intake")
    declared_it = (
        str(input_data.get("input_type") or features.get("input_type") or "")
        .strip()
        .lower()
    )
    resolved = infer_input_type(features, declared_it)
    expected = assistant.scorer.expected_features
    merged = apply_unsw_feature_aliases(features)
    ratio, present_ct, miss_ct, miss_list = flow_feature_completeness(merged, expected)

    min_numeric = max(4, int(len(expected) * 0.08))

    use_ml_flow = resolved == "network_flow" and present_ct >= min_numeric

    heuristic_model = (
        "web_request_intake" if resolved == "web_request" else "heuristic_intake"
    )

    _log_debug(
        "intake routing",
        {
            "received_keys": list(features.keys())[:40],
            "declared_input_type": declared_it or None,
            "resolved_input_type": resolved,
            "routed_model": (
                "IntelAssistantPipeline" if use_ml_flow else "heuristic_intake"
            ),
            "flow_columns_present": present_ct,
            "flow_columns_expected": len(expected),
            "missing_flow_columns_sample": miss_list[:12],
            "feature_completeness_ratio": round(ratio, 4),
        },
    )

    meta: Dict[str, Any] = {
        "input_type": resolved,
        "declared_input_type": declared_it or None,
        "request_source": source,
        "model_used": "unsw_nb15_flow" if use_ml_flow else heuristic_model,
        "evidence_basis": "model_plus_otx" if use_ml_flow else "rules_plus_otx",
        "feature_completeness": round(ratio, 4),
        "missing_feature_count": int(miss_ct),
        "analysis_mode": "ml_flow" if use_ml_flow else "rule_assisted",
        "native_flow_columns_present": int(present_ct),
    }

    if use_ml_flow:
        ml_in = dict(merged)

        for _ioc_k in ("indicator", "indicator_type", "ioc_type"):
            ml_in.pop(_ioc_k, None)
        analysis = assistant.analyze(ml_in, source=source)
        meta["attack_type_resolved"] = analysis.attack_type
        _log_debug(
            "ml path result",
            {
                "attack_type": analysis.attack_type,
                "attack_type_confidence": analysis.attack_type_confidence,
                "verdict": analysis.verdict,
                "routing_source": analysis.source,
            },
        )
        return analysis, meta

    atk_hint, mal_p, _, _, basis = _heuristic_classification(resolved, features)
    if resolved == "suspicious_ip":
        meta["evidence_basis"] = "rules_plus_otx"
    else:
        meta["evidence_basis"] = basis

    analysis = heuristic_intake_analysis(
        assistant,
        resolved,
        features,
        source=source,
        feature_completeness=ratio,
        missing_feature_count=miss_ct,
        model_used=heuristic_model,
    )
    if resolved == "suspicious_ip":
        rep = str((analysis.enrichment or {}).get("reputation") or "").lower()
        if rep == "malicious":
            analysis.attack_type = "malicious_indicator"
        elif rep == "suspicious":
            analysis.attack_type = "suspicious_ip"

    meta["attack_type_resolved"] = analysis.attack_type
    _log_debug(
        "heuristic path result",
        {
            "heuristic_attack_hint": atk_hint,
            "attack_type": analysis.attack_type,
            "verdict": analysis.verdict,
        },
    )
    return analysis, meta
