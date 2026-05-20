from __future__ import annotations

import hashlib
import ipaddress
import os
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import quote

try:
    import requests
except Exception:
    requests = None

from .normalized_schema import NormalizedRecord

_DEFAULT_OTX_API_KEY = (
    "d608a96a6fe3bece4932bf09564f0d60b3a728cd5a5ce7ae42c898ab02f053eb"
)


def _is_valid_otx_key(value: Optional[str]) -> bool:
    if not value:
        return False
    v = value.strip().strip('"').strip("'")
    if len(v) != 64:
        return False
    if not all(c in "0123456789abcdefABCDEF" for c in v):
        return False
    lowered = v.lower()
    if lowered.startswith("your_") or "your_" in lowered:
        return False
    return True


def _resolve_otx_key(arg_key: Optional[str]) -> str:
    for candidate in (arg_key, os.environ.get("OTX_API_KEY")):
        if _is_valid_otx_key(candidate):
            return candidate.strip().strip('"').strip("'")
    return _DEFAULT_OTX_API_KEY


@dataclass
class IOCEnrichment:

    indicator: str = ""
    ioc_type: str = ""
    reputation: str = "unknown"
    confidence: float = 0.0
    tags: List[str] = field(default_factory=list)
    mitre_tactics: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    providers: Dict[str, Any] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "indicator": self.indicator,
            "ioc_type": self.ioc_type,
            "reputation": self.reputation,
            "confidence": round(self.confidence, 3),
            "tags": list(self.tags),
            "mitre_tactics": list(self.mitre_tactics),
            "mitre_techniques": list(self.mitre_techniques),
            "providers": dict(self.providers),
            "notes": list(self.notes),
        }


class IOCProvider:

    name: str = "provider"

    def lookup(self, indicator: str, ioc_type: str) -> Dict[str, Any]:
        raise NotImplementedError

    @staticmethod
    def _hash01(indicator: str, salt: str = "") -> float:
        digest = hashlib.sha1((salt + "|" + indicator).encode("utf-8")).hexdigest()
        return (int(digest[:8], 16) % 10_000) / 10_000.0


class OTXProvider(IOCProvider):

    name = "otx"

    BASE_URL = "https://otx.alienvault.com/api/v1/indicators"
    REQUEST_TIMEOUT = float(os.getenv("OTX_TIMEOUT", "20") or 20)
    USER_AGENT = "ai-threat-intelligence-platform/1.0"

    def __init__(self, api_key: Optional[str] = None) -> None:
        self.api_key = _resolve_otx_key(api_key)

        self.has_user_key = _is_valid_otx_key(api_key) or _is_valid_otx_key(
            os.environ.get("OTX_API_KEY")
        )

    def lookup(self, indicator: str, ioc_type: str) -> Dict[str, Any]:
        indicator = (indicator or "").strip()
        if not indicator:
            return self._mock(indicator, source="skipped", reason="no indicator")

        skip = _should_skip_indicator(indicator, ioc_type)
        if skip is not None:
            mock = self._mock(indicator, source="skipped")
            mock["reason"] = skip
            return mock

        if not requests or not self.api_key:
            return self._mock(indicator, source="mock")

        endpoint = self._endpoint_for(indicator, ioc_type)
        if endpoint is None:
            return self._mock(
                indicator,
                source="skipped",
                reason=f"unsupported ioc_type '{ioc_type}'",
            )

        last_exc: Optional[Exception] = None
        resp = None
        for attempt in range(2):
            try:
                resp = requests.get(
                    endpoint,
                    headers={
                        "X-OTX-API-KEY": self.api_key,
                        "User-Agent": self.USER_AGENT,
                        "Accept": "application/json",
                    },
                    timeout=self.REQUEST_TIMEOUT,
                )
                last_exc = None
                break
            except Exception as exc:
                last_exc = exc
                if attempt == 0:
                    time.sleep(1.0)
        if last_exc is not None:
            mock = self._mock(indicator, source="error")
            mock["error"] = f"network: {last_exc}"
            return mock
        assert resp is not None

        if resp.status_code == 404:

            return {
                "indicator": indicator,
                "reputation_score": 0.0,
                "reputation": "clean",
                "pulse_count": 0,
                "tags": [],
                "source": "live",
                "raw": {"status": 404},
                "mock": False,
            }
        if not resp.ok:
            mock = self._mock(indicator, source="error")
            mock["error"] = f"http {resp.status_code}: {resp.text[:160]}"
            return mock

        try:
            data = resp.json()
        except ValueError as exc:
            mock = self._mock(indicator, source="error")
            mock["error"] = f"invalid json: {exc}"
            return mock

        return self._project_live(indicator, data)

    @classmethod
    def _endpoint_for(cls, indicator: str, ioc_type: str) -> Optional[str]:
        kind = (ioc_type or "").strip().lower()
        if kind in ("ip", "ipv4", "ipv4_address"):
            return f"{cls.BASE_URL}/IPv4/{quote(indicator, safe='')}/general"
        if kind in ("ipv6", "ipv6_address"):
            return f"{cls.BASE_URL}/IPv6/{quote(indicator, safe='')}/general"
        if kind in ("domain", "hostname", "fqdn"):
            return f"{cls.BASE_URL}/domain/{quote(indicator, safe='')}/general"
        if kind in ("url", "uri"):
            return f"{cls.BASE_URL}/url/{quote(indicator, safe='')}/general"
        if kind in ("hash", "file", "md5", "sha1", "sha256"):
            return f"{cls.BASE_URL}/file/{quote(indicator, safe='')}/general"

        if kind in ("", "auto", "unknown"):
            try:
                ipaddress.ip_address(indicator)
                family = "IPv6" if ":" in indicator else "IPv4"
                return f"{cls.BASE_URL}/{family}/{quote(indicator, safe='')}/general"
            except ValueError:
                pass
            if "://" in indicator:
                return f"{cls.BASE_URL}/url/{quote(indicator, safe='')}/general"
            if "." in indicator:
                return f"{cls.BASE_URL}/domain/{quote(indicator, safe='')}/general"
        return None

    @staticmethod
    def _project_live(indicator: str, data: Dict[str, Any]) -> Dict[str, Any]:
        pulse_info = data.get("pulse_info") or {}
        pulses = pulse_info.get("pulses") or []
        pulse_count = int(pulse_info.get("count") or len(pulses) or 0)

        tags: List[str] = []
        for pulse in pulses[:10]:
            for tag in (pulse.get("tags") or [])[:6]:
                if isinstance(tag, str) and tag.lower() not in tags:
                    tags.append(tag.lower())
        for tag in (data.get("tags") or [])[:10]:
            if isinstance(tag, str) and tag.lower() not in tags:
                tags.append(tag.lower())

        explicit_rep = data.get("reputation")
        if isinstance(explicit_rep, (int, float)) and explicit_rep < 0:
            score = 1.0
        elif pulse_count >= 5:
            score = min(1.0, 0.6 + min(pulse_count, 25) * 0.015)
        elif pulse_count >= 2:
            score = 0.5
        elif pulse_count == 1:
            score = 0.35
        else:
            score = 0.0

        return {
            "indicator": indicator,
            "reputation_score": round(score, 3),
            "reputation": _reputation_from_confidence(score),
            "pulse_count": pulse_count,
            "tags": tags,
            "source": "live",
            "raw": {
                "pulse_count": pulse_count,
                "type": data.get("type"),
                "type_title": data.get("type_title"),
                "country_name": data.get("country_name"),
                "asn": data.get("asn"),
            },
            "mock": False,
        }

    def _mock(
        self,
        indicator: str,
        *,
        source: str,
        reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        rep = self._hash01(indicator or "empty", "otx") if indicator else 0.0
        pulse_count = int(rep * 8) if indicator else 0
        tags: List[str]
        if rep > 0.7:
            tags = ["malware", "c2"]
        elif rep > 0.4:
            tags = ["scanning"]
        else:
            tags = []
        out: Dict[str, Any] = {
            "indicator": indicator,
            "reputation_score": round(rep, 3),
            "reputation": _reputation_from_confidence(rep),
            "pulse_count": pulse_count,
            "tags": tags,
            "source": source,
            "mock": source != "live",
        }
        if reason:
            out["reason"] = reason
        return out


def _should_skip_indicator(indicator: str, ioc_type: str) -> Optional[str]:
    kind = (ioc_type or "").strip().lower()
    val = indicator.strip()

    try:
        ip = ipaddress.ip_address(val)
        if ip.is_private:
            return "private indicator"
        if ip.is_loopback:
            return "loopback indicator"
        if ip.is_link_local:
            return "link-local indicator"
        if ip.is_multicast:
            return "multicast indicator"
        if ip.is_unspecified:
            return "unspecified indicator"
        if ip.is_reserved:
            return "reserved indicator"
        return None
    except ValueError:
        pass

    if kind in ("", "domain", "hostname", "fqdn"):
        low = val.lower()
        if (
            low in ("localhost",)
            or low.endswith(".local")
            or low.endswith(".lan")
            or low.endswith(".internal")
        ):
            return "non-public domain"
    return None


_MITRE_BY_ATTACK_TYPE: Dict[str, Dict[str, List[str]]] = {
    "ddos": {"tactics": ["Impact"], "techniques": ["T1498"]},
    "dos": {"tactics": ["Impact"], "techniques": ["T1499"]},
    "reconnaissance": {"tactics": ["Reconnaissance"], "techniques": ["T1595"]},
    "exploits": {"tactics": ["Initial Access"], "techniques": ["T1190"]},
    "backdoors": {"tactics": ["Command and Control"], "techniques": ["T1071"]},
    "mirai": {"tactics": ["Impact"], "techniques": ["T1498", "T1071"]},
    "gafgyt": {"tactics": ["Impact"], "techniques": ["T1498"]},
    "iiot_attack": {"tactics": ["Initial Access"], "techniques": ["T0817"]},
    "generic": {"tactics": ["Impact"], "techniques": ["T1489"]},
    "analysis": {"tactics": ["Discovery"], "techniques": ["T1046"]},
    "fuzzers": {"tactics": ["Reconnaissance"], "techniques": ["T1595.002"]},
    "shellcode": {"tactics": ["Execution"], "techniques": ["T1059"]},
    "worms": {"tactics": ["Lateral Movement"], "techniques": ["T1210"]},
}


def mitre_map_for(attack_type: Optional[str]) -> Dict[str, List[str]]:
    if not attack_type:
        return {"tactics": [], "techniques": []}
    return _MITRE_BY_ATTACK_TYPE.get(
        str(attack_type).strip().lower(), {"tactics": [], "techniques": []}
    )


class IOCEnricher:

    def __init__(self, providers: Optional[List[IOCProvider]] = None) -> None:
        self.providers: List[IOCProvider] = providers or [OTXProvider()]

    def enrich_record(
        self,
        record: NormalizedRecord,
        *,
        attack_type: Optional[str] = None,
    ) -> NormalizedRecord:
        result = self._enrich(record.indicator, record.ioc_type, attack_type)
        record.enrichment = result.to_dict()
        return record

    def enrich(
        self,
        indicator: str,
        ioc_type: str = "ip",
        *,
        attack_type: Optional[str] = None,
    ) -> IOCEnrichment:
        return self._enrich(indicator, ioc_type, attack_type)

    def _enrich(
        self,
        indicator: str,
        ioc_type: str,
        attack_type: Optional[str],
    ) -> IOCEnrichment:
        result = IOCEnrichment(indicator=indicator or "", ioc_type=ioc_type)
        if not indicator:
            result.notes.append("No indicator available; enrichment skipped.")
            return result

        tag_set: List[str] = []
        confidences: List[float] = []
        for provider in self.providers:
            try:
                data = provider.lookup(indicator, ioc_type)
            except Exception as exc:
                result.notes.append(f"{provider.name} error: {exc}")
                continue
            result.providers[provider.name] = data
            confidences.append(_provider_confidence(provider.name, data))
            tag_set.extend(data.get("tags") or data.get("categories") or [])

        if confidences:
            result.confidence = sum(confidences) / len(confidences)
        result.reputation = _reputation_from_confidence(result.confidence)

        seen: set[str] = set()
        for tag in tag_set:
            tag_l = str(tag).lower()
            if tag_l not in seen:
                seen.add(tag_l)
                result.tags.append(tag_l)

        mitre = mitre_map_for(attack_type)
        result.mitre_tactics = list(mitre["tactics"])
        result.mitre_techniques = list(mitre["techniques"])

        otx_data = (
            result.providers.get("otx") if isinstance(result.providers, dict) else None
        )
        if isinstance(otx_data, dict):
            source = otx_data.get("source") or (
                "live" if not otx_data.get("mock") else "mock"
            )
            reason = otx_data.get("reason") or otx_data.get("error")
            if source == "skipped":
                result.notes.append(
                    f"OTX lookup skipped ({reason})."
                    if reason
                    else "OTX lookup skipped."
                )
            elif source == "error":
                result.notes.append(
                    f"OTX lookup error ({reason})." if reason else "OTX lookup error."
                )
            elif source == "mock":
                result.notes.append(
                    "OTX responded with mock data (OTX_API_KEY not set)."
                )

        return result


def _provider_confidence(name: str, data: Dict[str, Any]) -> float:
    if not isinstance(data, dict):
        return 0.0
    if name == "otx":
        return float(data.get("reputation_score") or 0.0)
    return 0.0


def _reputation_from_confidence(c: float) -> str:
    if c >= 0.65:
        return "malicious"
    if c >= 0.35:
        return "suspicious"
    if c > 0:
        return "clean"
    return "unknown"
