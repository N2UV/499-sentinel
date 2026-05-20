from __future__ import annotations

import logging
import os
import threading
from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional

from threat_intel import IntelAssistantPipeline
from threat_intel.schema import AnalysisResult

from .case_event_logging import log_case_event
from .db import get_default_db
from .email_service import _should_alert, send_alert_email
from .intake_analysis import run_intake_analysis
from .justification import generate_justification
from .recommendation import get_recommended_fix
from .threat_intel_normalize import (
    build_threat_intel_otx,
    flat_otx_from_threat_intel,
    otx_block_ui_summary,
)

_ASSISTANT: Optional[IntelAssistantPipeline] = None
_ASSISTANT_LOCK = threading.Lock()
_LOG = logging.getLogger(__name__)


def _model_dir() -> str:
    return os.getenv("SENTINEL_MODEL_DIR") or os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "models"
    )


def get_assistant() -> IntelAssistantPipeline:
    global _ASSISTANT
    if _ASSISTANT is None:
        with _ASSISTANT_LOCK:

            if _ASSISTANT is None:
                _ASSISTANT = IntelAssistantPipeline(
                    model_dir=_model_dir(),
                    auto_persist=False,
                )
    return _ASSISTANT


def _clip_text(text: Optional[str], limit: int = 280) -> str:
    s = (text or "").strip()
    if not s:
        return ""
    if len(s) <= limit:
        return s
    return s[: max(0, limit - 1)] + "…"


def _utcnow_iso() -> str:
    return (
        datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    )


def _extract_features(input_data: Mapping[str, Any]) -> Dict[str, Any]:
    if not isinstance(input_data, Mapping):
        raise TypeError("input_data must be a mapping")
    if "features" in input_data and isinstance(input_data["features"], Mapping):
        return dict(input_data["features"])
    return dict(input_data)


def _risk_level_from_analysis(analysis: AnalysisResult) -> str:
    severity = (analysis.severity or "").strip().lower()
    if severity == "critical":
        return "CRITICAL"
    if severity == "high":
        return "HIGH"
    if severity == "medium":
        return "MEDIUM"
    if severity in ("low", "informational"):
        return "LOW"
    label = (analysis.risk_label or "").strip().lower()
    if label == "critical":
        return "CRITICAL"
    if label == "malicious":
        return "HIGH"
    if label == "suspicious":
        return "MEDIUM"
    if label in ("benign", "likely benign", "likely_benign"):
        return "LOW"
    return "UNKNOWN"


def _verdict_from_analysis(analysis: AnalysisResult) -> str:
    v = (analysis.verdict or "").strip().upper()
    if v == "MALICIOUS":
        return "MALICIOUS"
    if v in ("INVESTIGATE", "SUSPICIOUS"):
        return "INVESTIGATE"
    if v in ("LIKELY BENIGN", "LIKELY_BENIGN", "BENIGN"):
        return "BENIGN"
    if analysis.is_malicious:
        return "MALICIOUS"
    return v or "UNKNOWN"


def _confidence_level(probability: float) -> str:
    delta = abs(float(probability) - 0.5)
    if delta > 0.35:
        return "HIGH"
    if delta > 0.15:
        return "MEDIUM"
    return "LOW"


def _severity_label(analysis: AnalysisResult) -> str:
    raw = (analysis.severity or "").strip()
    if raw:
        return raw.title() if raw.isupper() else raw
    label = (analysis.risk_label or "").strip()
    return label.title() if label else "Informational"


def _attack_type_clean(analysis: AnalysisResult) -> Optional[str]:
    at = analysis.attack_type
    if not at:
        return None
    low = str(at).strip().lower()
    if low in ("none", "unknown", "n/a", ""):
        return None
    return str(at)


def _routing_fields(
    features: Mapping[str, Any],
    analysis: AnalysisResult,
    intake_meta: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    im = dict(intake_meta or {})
    selected = (
        str(im.get("model_used")).strip()
        if im.get("model_used")
        else (analysis.source or "unified-specialist")
    )
    mode = im.get("analysis_mode")
    if mode == "ml_flow":
        routing_confidence = round(float(analysis.confidence or 0.0), 4)
    else:
        routing_confidence = round(
            float(
                analysis.attack_type_confidence
                if analysis.attack_type_confidence is not None
                else (analysis.confidence or 0.0)
            ),
            4,
        )
    return {"routing_model": selected, "routing_confidence": routing_confidence}


def _evidence_basis(analysis: AnalysisResult) -> str:
    items = [str(e) for e in (analysis.evidence or []) if e]
    if not items:
        return ""
    return " | ".join(items[:6])


def _full_result_block(
    analysis: AnalysisResult,
    otx: Mapping[str, Any],
    intake_meta: Optional[Mapping[str, Any]] = None,
    *,
    flat_attack_type: Optional[str] = None,
    threat_intel: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    im = dict(intake_meta or {})
    mode = im.get("analysis_mode")
    if mode == "rule_assisted":
        routing_reason = (
            f"Intake type '{im.get('input_type')}' was analyzed with rule-assisted logic "
            f"({im.get('evidence_basis')}). UNSW-NB15 flow model skipped — native column "
            f"coverage {float(im.get('feature_completeness') or 0):.0%} "
            f"({im.get('missing_feature_count', 0)} trained fields missing)."
        )
    elif mode == "ml_flow":
        routing_reason = (
            f"Sufficient UNSW-style flow statistics present ({im.get('native_flow_columns_present')} "
            f"columns). Routed to the trained flow specialist ({im.get('model_used') or analysis.source or 'unsw_nb15'})."
        )
    else:
        routing_reason = f"Input matched source '{analysis.source or 'unknown'}'."
    use_ml = mode == "ml_flow"
    selected_model = (
        str(im.get("model_used") or analysis.source or "unsw_nb15_flow")
        if use_ml
        else str(im.get("model_used") or analysis.source or "heuristic_intake")
    )
    route_conf = (
        round(float(analysis.confidence or 0.0), 4)
        if use_ml
        else round(
            float(
                analysis.attack_type_confidence
                if analysis.attack_type_confidence is not None
                else (analysis.confidence or 0.0)
            ),
            4,
        )
    )
    intake_block = {
        "input_type": im.get("input_type"),
        "declared_input_type": im.get("declared_input_type"),
        "request_source": im.get("request_source"),
        "model_used": im.get("model_used"),
        "evidence_basis": im.get("evidence_basis"),
        "analysis_mode": im.get("analysis_mode"),
        "feature_completeness": im.get("feature_completeness"),
        "missing_feature_count": im.get("missing_feature_count"),
        "native_flow_columns_present": im.get("native_flow_columns_present"),
        "attack_type_resolved": im.get("attack_type_resolved")
        or flat_attack_type
        or _attack_type_clean(analysis),
    }
    attack_display = flat_attack_type or _attack_type_clean(analysis) or "N/A"
    ti_otx: Mapping[str, Any] = {}
    if isinstance(threat_intel, Mapping):
        inner = threat_intel.get("otx")
        if isinstance(inner, Mapping):
            ti_otx = inner
    if ti_otx:
        enr_available = bool(ti_otx.get("available"))
        enr_label = otx_block_ui_summary(ti_otx)
        enr_pulse = ti_otx.get("pulse_count")
        enr_tags = ti_otx.get("tags") or []
        enr_source = ti_otx.get("source")
    else:
        enrichment = analysis.enrichment or {}
        enr_available = (
            bool(enrichment.get("available")) and otx.get("otx_source") == "live"
        )
        enr_label = _human_otx_label(otx, enrichment)
        enr_pulse = otx.get("otx_pulse_count")
        enr_tags = otx.get("otx_tags") or []
        enr_source = otx.get("otx_source")
    return {
        "routing": {
            "selected_model": selected_model,
            "confidence": route_conf,
            "reason": routing_reason,
        },
        "prediction": {
            "verdict": _verdict_from_analysis(analysis),
            "probability": round(float(analysis.confidence or 0.0), 4),
            "threshold": 0.5,
            "confidence_level": _confidence_level(float(analysis.confidence or 0.0)),
        },
        "attack": {
            "type": attack_display,
            "confidence": round(float(analysis.attack_type_confidence or 0.0), 4),
        },
        "enrichment": {
            "otx_reputation": enr_label,
            "available": enr_available,
            "pulse_count": enr_pulse,
            "tags": list(enr_tags) if isinstance(enr_tags, (list, tuple)) else [],
            "source": enr_source,
        },
        "analysis": {
            "risk_score": int(round(float(analysis.risk_score or 0))),
            "risk_level": _severity_label(analysis),
            "recommended_action": analysis.recommended_action or "",
        },
        "explanation": analysis.explanation or "",
        "intake": intake_block,
    }


def _human_otx_label(otx: Mapping[str, Any], enrichment: Mapping[str, Any]) -> str:
    rep = (otx.get("otx_reputation") or "unknown").lower()
    pulses = otx.get("otx_pulse_count")
    source = otx.get("otx_source") or ""
    if source == "skipped":
        reason = enrichment.get("skip_reason") or "indicator skipped"
        return f"OTX skipped ({reason})"
    if source == "error":
        return f"OTX error: {otx.get('otx_error') or 'unknown error'}"
    if rep == "malicious":
        return (
            f"OTX malicious — referenced in {pulses} pulses"
            if pulses
            else "OTX malicious"
        )
    if rep == "suspicious":
        return f"OTX suspicious ({pulses} pulses)" if pulses else "OTX suspicious"
    if rep in ("clean", "benign"):
        return "OTX clean — no malicious history"
    return "OTX no enrichment data"


def _analysis_to_payload(
    analysis: AnalysisResult,
    features: Mapping[str, Any],
    intake_meta: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    enrichment = analysis.enrichment or {}
    indicator = analysis.indicator or None
    indicator_type = (
        enrichment.get("indicator_type") if isinstance(enrichment, Mapping) else None
    )

    threat_intel = build_threat_intel_otx(
        enrichment,
        indicator=indicator,
        indicator_type=indicator_type,
    )
    flat_otx = flat_otx_from_threat_intel(threat_intel)
    ti_inner = (
        threat_intel.get("otx") if isinstance(threat_intel.get("otx"), Mapping) else {}
    )
    otx = {
        "otx_reputation": flat_otx["otx_reputation"],
        "otx_pulse_count": flat_otx["otx_pulse_count"],
        "otx_tags": flat_otx["otx_tags"],
        "otx_source": str(ti_inner.get("source") or "skipped"),
        "otx_error": ti_inner.get("error"),
    }
    routing = _routing_fields(features, analysis, intake_meta)
    im = dict(intake_meta or {})

    risk_level = _risk_level_from_analysis(analysis)
    verdict = _verdict_from_analysis(analysis)
    severity = _severity_label(analysis)
    attack_type = _attack_type_clean(analysis)
    if not attack_type:
        if verdict == "BENIGN":
            attack_type = "none"
        else:
            attack_type = "suspicious_activity"
    probability = round(float(analysis.confidence or 0.0), 4)
    risk_score = int(round(float(analysis.risk_score or 0)))

    evidence_basis = (im.get("evidence_basis") or "").strip() or _evidence_basis(
        analysis
    )

    payload: Dict[str, Any] = {
        "created_at": analysis.timestamp or _utcnow_iso(),
        "source": im.get("request_source") or analysis.source or "unknown",
        "indicator": indicator,
        "indicator_type": indicator_type,
        "verdict": verdict,
        "attack_type": attack_type,
        "ml_probability": probability,
        "confidence_level": _confidence_level(probability),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "severity": severity,
        "recommended_action": analysis.recommended_action or "",
        "explanation": analysis.explanation or "",
        "otx_reputation": flat_otx["otx_reputation"],
        "otx_pulse_count": flat_otx["otx_pulse_count"],
        "otx_tags": flat_otx["otx_tags"],
        "threat_intel": dict(threat_intel),
        "routing_model": routing["routing_model"],
        "routing_confidence": routing["routing_confidence"],
        "evidence_basis": evidence_basis,
        "raw_input": dict(features),
        "status": "New",
        "assigned_to": None,
        "email_sent": False,
    }

    payload["justification"] = generate_justification(
        {
            "verdict": verdict,
            "risk_level": risk_level,
            "risk_score": risk_score,
            "probability": probability,
            "attack_type": attack_type,
            "indicator": indicator,
            "threat_intel": threat_intel,
            "recommended_action": (analysis.recommended_action or "").strip(),
        }
    )
    if not payload["explanation"]:
        payload["explanation"] = payload["justification"]

    payload["recommended_fix"] = get_recommended_fix(
        risk_level,
        attack_type,
        verdict=verdict,
        indicator_type=indicator_type,
    )

    payload["full_result"] = _full_result_block(
        analysis,
        otx,
        intake_meta,
        flat_attack_type=attack_type,
        threat_intel=threat_intel,
    )
    payload["full_result"]["recommended_fix"] = payload["recommended_fix"]
    payload["full_result"]["justification"] = payload["justification"]
    payload["full_result"]["threat_intel"] = dict(threat_intel)
    payload["full_result"]["otx"] = {
        "reputation": ti_inner.get("reputation"),
        "pulse_count": ti_inner.get("pulse_count"),
        "tags": list(ti_inner.get("tags") or []),
        "source": ti_inner.get("source"),
        "error": ti_inner.get("error"),
        "available": ti_inner.get("available"),
        "queried": ti_inner.get("queried"),
        "skipped": str(ti_inner.get("source") or "") == "skipped",
        "skip_reason": (
            ti_inner.get("error")
            if str(ti_inner.get("source") or "") == "skipped"
            else None
        ),
    }

    return payload


def _log_analyze_final(
    intake_meta: Optional[Mapping[str, Any]], payload: Mapping[str, Any]
) -> None:
    if os.getenv("SENTINEL_INTAKE_DEBUG", "").strip().lower() not in (
        "1",
        "true",
        "yes",
    ):
        return
    im = dict(intake_meta or {})
    ind = (payload.get("indicator") or "").strip()
    at = (payload.get("attack_type") or "").strip()
    synthetic_title = f"{at}:{ind[:48]}" if ind or at else ""
    _LOG.info(
        "[analyze-final] input_type=%s analysis_mode=%s model_used=%s attack_type=%s "
        "verdict=%s risk_score=%s title=%s persisted_attack_type=%s evidence_basis=%s",
        im.get("input_type"),
        im.get("analysis_mode"),
        im.get("model_used"),
        at,
        payload.get("verdict"),
        payload.get("risk_score"),
        synthetic_title,
        payload.get("attack_type"),
        payload.get("evidence_basis"),
    )


def _log_threat_intel_enrichment_event(
    db: Any,
    threat_id: str,
    threat_intel: Mapping[str, Any],
) -> None:
    otx = (
        threat_intel.get("otx") if isinstance(threat_intel.get("otx"), Mapping) else {}
    )
    src = str(otx.get("source") or "")
    if otx.get("available") and src == "live":
        title = "OTX enrichment completed"
        rep = str(otx.get("reputation") or "unknown")
        pulses = otx.get("pulse_count")
        tags = otx.get("tags") or []
        tag_s = ", ".join(str(t) for t in tags[:12]) if isinstance(tags, list) else ""
        desc = f"Reputation: {rep}; pulses: {pulses}; tags: {tag_s}".strip()
    elif src == "error":
        title = "OTX enrichment unavailable"
        desc = str(otx.get("error") or "unknown error")
    else:
        title = "OTX enrichment skipped"
        desc = str(otx.get("error") or src or "skipped")
    log_case_event(
        db,
        threat_id=threat_id,
        event_type="threat_intel_enrichment",
        title=title,
        description=(desc[:2000] if desc else None),
        metadata={"source": src, "available": bool(otx.get("available"))},
    )


def process_threat(input_data: Mapping[str, Any]) -> Dict[str, Any]:
    features = _extract_features(input_data)

    assistant = get_assistant()
    analysis, intake_meta = run_intake_analysis(input_data, features, assistant)
    payload = _analysis_to_payload(analysis, features, intake_meta=intake_meta)
    _log_analyze_final(intake_meta, payload)

    db = get_default_db()
    threat_id = db.save_threat(payload)
    payload["id"] = threat_id

    log_case_event(
        db,
        threat_id=threat_id,
        event_type="case_created",
        title="Case created",
        description=("Threat was analyzed and saved by the detection pipeline."),
    )
    try:
        _log_threat_intel_enrichment_event(
            db, threat_id, payload.get("threat_intel") or {}
        )
    except Exception as exc:
        _LOG.warning("threat_intel enrichment event skipped: %s", exc)
    exp_clip = _clip_text(payload.get("explanation"))
    if exp_clip:
        log_case_event(
            db,
            threat_id=threat_id,
            event_type="explanation_generated",
            title="Explanation generated",
            description=exp_clip,
        )
    fix_clip = _clip_text(payload.get("recommended_fix"))
    if fix_clip:
        log_case_event(
            db,
            threat_id=threat_id,
            event_type="recommended_fix_generated",
            title="Recommended fixes generated",
            description=fix_clip,
        )

    sent = False
    try:
        sent = bool(send_alert_email(payload))
    except Exception as exc:
        print(f"[pipeline] email send failed: {exc}")
        sent = False
    payload["email_sent"] = sent
    if sent:
        try:
            db.mark_email_sent(threat_id, True)
        except Exception as exc:
            print(f"[pipeline] mark_email_sent failed: {exc}")
        log_case_event(
            db,
            threat_id=threat_id,
            event_type="email_notification_sent",
            title="Alert email sent",
            description="SOC alert email was accepted for delivery.",
        )
    elif _should_alert(payload):
        log_case_event(
            db,
            threat_id=threat_id,
            event_type="email_notification_failed",
            title="Alert email failed or skipped",
            description=(
                "An alert met the risk threshold but no email was sent. "
                "Verify SMTP configuration and ALERT_EMAIL_TO."
            ),
        )

    return payload


__all__ = ["process_threat", "get_assistant"]
