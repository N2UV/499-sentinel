from __future__ import annotations

from typing import Optional

_RISK_LEVEL_FIXES = {
    "CRITICAL": (
        "Isolate affected host immediately, block the indicator at the "
        "firewall/WAF, preserve volatile artefacts, and escalate to the "
        "SOC lead within the response-time SLA."
    ),
    "HIGH": (
        "Contain affected host, block the indicator at the perimeter, "
        "review recent connections from this source, and open a SOC "
        "ticket for follow-up."
    ),
    "MEDIUM": (
        "Investigate the source, monitor activity for 24 hours, and "
        "validate against threat-intel before deciding on containment."
    ),
    "LOW": ("Log and continue monitoring; keep the event for trend analysis."),
    "UNKNOWN": ("Escalate to an analyst for manual review before blocking."),
}


_FIX_RECON = (
    "Rate-limit the source, review exposed services, block repeated "
    "scan attempts at the firewall, and harden any open ports that do "
    "not need to be public."
)

_FIX_WEB_EXPLOIT = (
    "Inspect web/application logs for the affected endpoint, validate "
    "input sanitisation and parameterised queries, patch the vulnerable "
    "endpoint, and add a WAF rule that blocks the observed payload."
)

_FIX_DOS = (
    "Throttle the source at the edge, engage the upstream provider if "
    "traffic is sustained, scale capacity for the targeted service, and "
    "preserve flow records for post-incident review."
)

_FIX_MALWARE_C2 = (
    "Pull the host offline, capture a memory image, hunt for "
    "persistence mechanisms across the same subnet, and rotate "
    "credentials used from the affected host."
)

_FIX_BRUTE_CRED = (
    "Lock out the source temporarily, force password resets on targeted "
    "accounts, enforce MFA, and review authentication logs for "
    "successful logins from the same source."
)

_FIX_PHISHING = (
    "Quarantine related messages, pull URLs/attachments for sandbox "
    "analysis, notify affected users, and run a short awareness comms "
    "round if the campaign is broad."
)

_FIX_PRIV_ESC = (
    "Revoke elevated sessions, audit recent privilege changes, rotate "
    "service-account credentials, and enable just-in-time elevation if "
    "available."
)

_FIX_LATERAL = (
    "Isolate the affected segment, sweep peers for the same indicator, "
    "and tighten east-west firewall rules around the host."
)

_ATTACK_TYPE_FAMILIES = (
    (("scan", "recon", "fuzzer", "discovery"), _FIX_RECON, "RECON"),
    (
        (
            "sql injection",
            "xss",
            "cross-site",
            "command injection",
            "rce",
            "lfi",
            "rfi",
            "ssrf",
            "exploit",
        ),
        _FIX_WEB_EXPLOIT,
        "WEB",
    ),
    (("ddos", "dos", "flood", "amplification"), _FIX_DOS, "DOS"),
    (
        (
            "backdoor",
            "shellcode",
            "c2",
            "command and control",
            "beacon",
            "trojan",
            "rat",
            "malware",
            "botnet",
            "mirai",
            "gafgyt",
        ),
        _FIX_MALWARE_C2,
        "MALWARE",
    ),
    (("brute", "credential", "stuffing"), _FIX_BRUTE_CRED, "BRUTE"),
    (("phish",), _FIX_PHISHING, "PHISH"),
    (("privilege", "escalation"), _FIX_PRIV_ESC, "PRIVESC"),
    (("worm", "lateral"), _FIX_LATERAL, "LATERAL"),
)


def _classify_attack(attack_type: Optional[str]) -> Optional[str]:
    if not attack_type:
        return None
    key = str(attack_type).strip().lower()
    if key in ("", "n/a", "none", "unknown"):
        return None
    for keywords, fix, family in _ATTACK_TYPE_FAMILIES:
        if any(k in key for k in keywords):
            return family
    return None


def _fix_for_family(family: str) -> str:
    return {
        "RECON": _FIX_RECON,
        "WEB": _FIX_WEB_EXPLOIT,
        "DOS": _FIX_DOS,
        "MALWARE": _FIX_MALWARE_C2,
        "BRUTE": _FIX_BRUTE_CRED,
        "PHISH": _FIX_PHISHING,
        "PRIVESC": _FIX_PRIV_ESC,
        "LATERAL": _FIX_LATERAL,
    }.get(family, _RISK_LEVEL_FIXES["UNKNOWN"])


def get_recommended_fix(
    risk_level: Optional[str],
    attack_type: Optional[str] = None,
    *,
    verdict: Optional[str] = None,
    indicator_type: Optional[str] = None,
) -> str:
    level = (risk_level or "").strip().upper()
    v = (verdict or "").strip().upper()

    if v in ("BENIGN", "LIKELY BENIGN", "LIKELY_BENIGN"):
        return (
            "No blocking action required. Continue monitoring and keep "
            "the event for trend analysis."
        )

    if v == "UNKNOWN" or level not in _RISK_LEVEL_FIXES or level == "UNKNOWN":
        return _RISK_LEVEL_FIXES["UNKNOWN"]

    base = _RISK_LEVEL_FIXES[level]
    family = _classify_attack(attack_type)

    if family is not None and level in ("CRITICAL", "HIGH", "MEDIUM"):
        return f"{base} {_fix_for_family(family)}"

    if (
        v == "MALICIOUS"
        and (indicator_type or "").lower() in ("public_ip", "ip", "ipv4", "ipv6")
        and level in ("CRITICAL", "HIGH")
    ):
        return (
            f"{base} Block the source IP at the firewall/WAF, isolate "
            "affected hosts, review recent connections from this "
            "indicator, and create a SOC ticket for follow-up."
        )

    return base


__all__ = ["get_recommended_fix"]
