from __future__ import annotations

import os
from typing import Any, Dict, List, Mapping, Optional


from threat_intel import EmailNotifier

from .threat_intel_normalize import otx_block_email_prefix

_TRIGGER_LEVELS = {"HIGH", "CRITICAL"}


def _split_recipients(value: Optional[str]) -> List[str]:
    if not value:
        return []
    return [part.strip() for part in value.replace(";", ",").split(",") if part.strip()]


def _risk_threshold() -> int:
    raw = (os.getenv("EMAIL_RISK_THRESHOLD") or "").strip()
    if not raw:
        return 70
    try:
        return max(0, min(100, int(float(raw))))
    except (TypeError, ValueError):
        return 70


def _should_alert(threat: Mapping[str, Any]) -> bool:

    risk_level = str(threat.get("risk_level") or "").strip().upper()
    if risk_level in _TRIGGER_LEVELS:
        return True
    verdict = str(threat.get("verdict") or "").strip().upper()
    if verdict == "MALICIOUS":
        try:
            score = int(float(threat.get("risk_score") or 0))
        except (TypeError, ValueError):
            score = 0
        if score >= _risk_threshold():
            return True
    return False


def _dashboard_link(threat_id: Any) -> Optional[str]:
    base = (os.getenv("DASHBOARD_BASE_URL") or "").strip().rstrip("/")
    if not base or not threat_id:
        return None
    return f"{base}/cases/{threat_id}"


def _otx_line_for_email(threat: Mapping[str, Any]) -> str:
    ti = threat.get("threat_intel")
    full = threat.get("full_result") or {}
    otx_inner: Optional[Dict[str, Any]] = None
    if isinstance(ti, Mapping) and isinstance(ti.get("otx"), dict):
        otx_inner = dict(ti["otx"])
    elif isinstance(full, Mapping):
        fti = full.get("threat_intel")
        if isinstance(fti, Mapping) and isinstance(fti.get("otx"), dict):
            otx_inner = dict(fti["otx"])
    if otx_inner:
        return otx_block_email_prefix(otx_inner)
    rep = threat.get("otx_reputation") or "unknown"
    pulses = threat.get("otx_pulse_count")
    line = f"Reputation: {rep}"
    if pulses is not None:
        line += f" | Pulses: {pulses}"
    tags = threat.get("otx_tags") or []
    if isinstance(tags, list) and tags:
        line += f" | Tags: {', '.join(str(t) for t in tags[:5])}"
    return line


def _build_body(threat: Mapping[str, Any]) -> str:
    otx_line = _otx_line_for_email(threat)

    explanation = (
        threat.get("explanation")
        or threat.get("justification")
        or "(no explanation available)"
    )
    fix = threat.get("recommended_fix") or "(no recommendation)"

    lines = [
        "SOC ALERT — Threat detected",
        "=" * 60,
        f"Threat ID:     {threat.get('id', 'n/a')}",
        f"Indicator:     {threat.get('indicator') or 'n/a'}",
        f"Verdict:       {threat.get('verdict', 'UNKNOWN')}",
        f"Attack type:   {threat.get('attack_type') or 'n/a'}",
        f"Risk score:    {threat.get('risk_score', 'n/a')}",
        f"Severity:      {threat.get('severity') or threat.get('risk_level') or 'UNKNOWN'}",
        f"OTX:           {otx_line}",
        "",
        "Explanation",
        "-" * 60,
        str(explanation),
        "",
        "Recommended Fix",
        "-" * 60,
        str(fix),
    ]
    link = _dashboard_link(threat.get("id"))
    if link:
        lines.append("")
        lines.append(f"Dashboard: {link}")
    lines.append("")
    lines.append("-- AI Threat Intelligence Platform")
    return "\n".join(lines)


def send_alert_email(threat: Mapping[str, Any], *, force: bool = False) -> bool:
    if not force and not _should_alert(threat):
        return False

    recipients = _split_recipients(os.getenv("ALERT_EMAIL_TO"))
    if not recipients:
        print("[email_service] ALERT_EMAIL_TO not set — skipping alert email.")
        return False

    sender = (
        os.getenv("ALERT_EMAIL_FROM")
        or os.getenv("SMTP_SENDER")
        or os.getenv("SMTP_USER")
        or "threat-intel@localhost"
    )

    try:
        notifier = EmailNotifier(
            smtp_host=os.getenv("SMTP_HOST"),
            smtp_port=int(os.getenv("SMTP_PORT", "587") or 587),
            username=os.getenv("SMTP_USER"),
            password=os.getenv("SMTP_PASSWORD"),
            sender=sender,
            use_tls=os.getenv("SMTP_USE_TLS", "true").strip().lower() != "false",
        )
    except Exception as exc:
        print(f"[email_service] notifier init failed: {exc}")
        return False

    risk_level = str(threat.get("risk_level") or "").strip().upper() or "HIGH"
    description = (
        f"Threat #{threat.get('id', '?')}: "
        f"{threat.get('verdict', 'UNKNOWN')} / "
        f"{threat.get('attack_type') or 'unclassified'}"
    )
    try:
        subject = EmailNotifier.format_nca_subject(
            severity=risk_level.title() or "High",
            timeframe=_timeframe_for(risk_level),
            description=description,
        )
    except Exception:
        subject = f"[SOC ALERT][{risk_level}] {description}"

    body = _build_body(threat)
    try:
        return bool(notifier.send(recipients, subject, body))
    except Exception as exc:
        print(f"[email_service] notifier.send failed: {exc}")
        return False


def _timeframe_for(risk_level: str) -> str:
    if risk_level == "CRITICAL":
        return "Respond immediately"
    if risk_level == "HIGH":
        return "Respond within 4 hours"
    return "Respond within 24 hours"


__all__ = ["send_alert_email", "_should_alert"]
