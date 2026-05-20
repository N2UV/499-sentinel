from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class ClassificationResult:

    is_malicious: bool
    malicious_probability: float
    attack_type: str = "unknown"
    attack_type_confidence: Optional[float] = None
    threshold_used: float = 0.5
    threshold_mode: str = "default"


@dataclass
class EnrichmentContext:

    port_info: Optional[str] = None
    protocol_info: Optional[str] = None
    flow_anomalies: List[str] = field(default_factory=list)
    threat_indicators: List[str] = field(default_factory=list)
    feature_contributions: List[tuple] = field(default_factory=list)


@dataclass
class AnalysisResult:

    is_malicious: bool
    attack_type: str
    risk_score: int
    risk_label: str
    severity: str
    response_timeframe: str
    confidence: float
    evidence: List[str]
    explanation: str
    recommended_action: str
    verdict: str = "UNKNOWN"
    attack_type_confidence: Optional[float] = None
    source: str = "unknown"
    indicator: str = ""
    timestamp: str = ""
    mitre_tactics: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    enrichment: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict,
            "is_malicious": self.is_malicious,
            "attack_type": self.attack_type,
            "confidence": round(self.confidence, 4),
            "risk_score": self.risk_score,
            "risk_label": self.risk_label,
            "severity": self.severity,
            "response_timeframe": self.response_timeframe,
            "recommended_action": self.recommended_action,
            "explanation": self.explanation,
            "evidence": self.evidence,
            "source": self.source,
            "indicator": self.indicator,
            "timestamp": self.timestamp,
            "mitre_tactics": list(self.mitre_tactics),
            "mitre_techniques": list(self.mitre_techniques),
            "enrichment": dict(self.enrichment),
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_list_item(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "indicator": self.indicator,
            "source": self.source,
            "verdict": self.verdict,
            "risk_label": self.risk_label,
            "risk_score": self.risk_score,
            "attack_type": self.attack_type,
            "recommended_action": self.recommended_action,
        }

    def to_detail_view(self) -> Dict[str, Any]:
        return {
            "summary": {
                "verdict": self.verdict,
                "risk_score": self.risk_score,
                "risk_label": self.risk_label,
                "severity": self.severity,
                "confidence": round(self.confidence, 4),
                "attack_type": self.attack_type,
                "recommended_action": self.recommended_action,
                "response_timeframe": self.response_timeframe,
            },
            "identity": {
                "source": self.source,
                "indicator": self.indicator,
                "timestamp": self.timestamp,
            },
            "explanation_panel": {
                "narrative": self.explanation,
                "evidence": list(self.evidence),
                "mitre_tactics": list(self.mitre_tactics),
                "mitre_techniques": list(self.mitre_techniques),
            },
            "enrichment": dict(self.enrichment),
        }
