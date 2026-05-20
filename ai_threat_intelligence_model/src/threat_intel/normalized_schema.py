from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict


@dataclass
class NormalizedRecord:

    source: str = "unknown"
    ioc_type: str = "flow"
    indicator: str = ""
    timestamp: str = ""
    network_features: Dict[str, Any] = field(default_factory=dict)
    context_features: Dict[str, Any] = field(default_factory=dict)
    enrichment: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "ioc_type": self.ioc_type,
            "indicator": self.indicator,
            "timestamp": self.timestamp,
            "network_features": dict(self.network_features),
            "context_features": dict(self.context_features),
            "enrichment": dict(self.enrichment),
        }

    def scorer_payload(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {}
        payload.update(self.network_features)
        payload.update(self.context_features)
        return payload
