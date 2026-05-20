from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List, Optional

from .schema import AnalysisResult


class ResultStore:

    def __init__(self, base_dir: str = "analysis_results") -> None:
        self.base = Path(base_dir)
        self.base.mkdir(parents=True, exist_ok=True)
        self.jsonl_path = self.base / "analysis_results.jsonl"
        self.latest_path = self.base / "latest.json"

    def save_batch(self, results: Iterable[AnalysisResult]) -> List[str]:
        items = list(results)
        if not items:
            return []

        written: List[str] = []
        with self.jsonl_path.open("a", encoding="utf-8") as f:
            for r in items:
                payload = r.to_dict()

                if not payload.get("timestamp"):
                    payload["timestamp"] = _now_iso()
                    r.timestamp = payload["timestamp"]
                f.write(json.dumps(payload, default=str) + os.linesep)
                written.append(payload["timestamp"])

        latest_payload = [r.to_dict() for r in items]
        self.latest_path.write_text(
            json.dumps(latest_payload, indent=2, default=str), encoding="utf-8"
        )
        return written

    def save_one(self, result: AnalysisResult) -> Optional[str]:
        written = self.save_batch([result])
        return written[0] if written else None


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
