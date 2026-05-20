from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

import joblib
import numpy as np
import pandas as pd
from sklearn.pipeline import Pipeline

from .feature_schema import FeatureSchema

_LOG = logging.getLogger(__name__)


@dataclass
class SpecialistPrediction:

    source_name: str
    is_malicious: bool
    malicious_probability: float
    risk_score: int
    attack_type: Optional[str] = None
    attack_type_confidence: Optional[float] = None
    threshold_used: float = 0.5
    threshold_mode: str = "default"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class SpecialistModel:

    def __init__(
        self,
        name: str,
        *,
        binary_pipeline: Pipeline,
        attack_pipeline: Optional[Pipeline] = None,
        preprocessor: Optional[Any] = None,
        schema: FeatureSchema,
        metrics: Optional[Dict[str, Any]] = None,
    ) -> None:
        if binary_pipeline is None:
            raise ValueError(f"specialist '{name}' requires a binary_pipeline")
        self.name = name
        self.binary_pipeline = binary_pipeline
        self.attack_pipeline = attack_pipeline
        self.preprocessor = preprocessor
        self.schema = schema
        self.metrics: Dict[str, Any] = dict(metrics or {})

    @property
    def threshold(self) -> float:
        thresholds = (self.metrics or {}).get("thresholds") or {}
        balanced = thresholds.get("balanced") or {}
        thr = balanced.get("threshold")
        if thr is None:
            return 0.5
        try:
            return float(thr)
        except (TypeError, ValueError) as exc:
            raise RuntimeError(
                f"Specialist '{self.name}': thresholds.balanced.threshold is "
                f"present but not numeric ({thr!r}).  Re-run training."
            ) from exc

    @property
    def threshold_mode(self) -> str:
        thresholds = (self.metrics or {}).get("thresholds") or {}
        return (
            "balanced"
            if (thresholds.get("balanced") or {}).get("threshold")
            else "default"
        )

    def predict(self, record: Mapping[str, Any]) -> SpecialistPrediction:
        return self.predict_batch([record])[0]

    def predict_batch(
        self, records: List[Mapping[str, Any]]
    ) -> List[SpecialistPrediction]:
        if not records:
            return []
        cols = list(self.schema.expected_columns)
        rows = [{c: r.get(c, np.nan) for c in cols} for r in records]
        df = pd.DataFrame(rows, columns=cols)

        proba = self.binary_pipeline.predict_proba(df)
        classes = list(self.binary_pipeline[-1].classes_)
        try:
            pos_idx = classes.index(1)
        except ValueError:
            pos_idx = int(np.argmax([str(c) == "1" for c in classes]))
        scores = proba[:, pos_idx]
        thr = self.threshold
        thr_mode = self.threshold_mode
        if thr_mode == "balanced":
            stored = ((self.metrics or {}).get("thresholds") or {}).get(
                "balanced"
            ) or {}
            mt_thr = stored.get("threshold")
            if mt_thr is None:
                raise RuntimeError(
                    f"Specialist '{self.name}': threshold_mode is 'balanced' but "
                    f"metrics.thresholds.balanced.threshold is missing."
                )
            if abs(float(mt_thr) - float(thr)) > 1e-6:
                raise RuntimeError(
                    f"Specialist '{self.name}': threshold invariant violated — "
                    f"active threshold {thr} != metrics.thresholds.balanced.threshold {mt_thr}."
                )

        atk_labels: Optional[np.ndarray] = None
        atk_conf: Optional[np.ndarray] = None
        if self.attack_pipeline is not None:
            try:
                atk_labels = self.attack_pipeline.predict(df)
                atk_proba = self.attack_pipeline.predict_proba(df)
                atk_conf = atk_proba.max(axis=1)
            except Exception:
                atk_labels = None
                atk_conf = None

        out: List[SpecialistPrediction] = []
        for i in range(len(df)):
            p = float(scores[i])
            is_mal = bool(p >= thr)
            atk: Optional[str] = None
            atk_c: Optional[float] = None
            if is_mal and atk_labels is not None:
                lbl = str(atk_labels[i])
                if lbl not in ("benign", "unknown", ""):
                    atk = lbl
                    atk_c = float(atk_conf[i]) if atk_conf is not None else None
            out.append(
                SpecialistPrediction(
                    source_name=self.name,
                    is_malicious=is_mal,
                    malicious_probability=p,
                    risk_score=int(round(p * 100)),
                    attack_type=atk,
                    attack_type_confidence=atk_c,
                    threshold_used=thr,
                    threshold_mode=thr_mode,
                )
            )
        return out

    def save(self, model_dir: str | Path) -> Dict[str, str]:
        model_dir = Path(model_dir)
        model_dir.mkdir(parents=True, exist_ok=True)
        paths: Dict[str, str] = {}

        bp = model_dir / f"{self.name}_binary.joblib"
        joblib.dump(self.binary_pipeline, bp)
        paths["binary_path"] = bp.name

        if self.attack_pipeline is not None:
            ap = model_dir / f"{self.name}_attack.joblib"
            joblib.dump(self.attack_pipeline, ap)
            paths["attack_path"] = ap.name

        if self.preprocessor is not None:
            pp = model_dir / f"{self.name}_preprocessor.joblib"
            try:
                joblib.dump(self.preprocessor, pp)
                paths["preprocessor_path"] = pp.name
            except Exception:
                pass

        sp = model_dir / f"{self.name}_schema.json"
        sp.write_text(json.dumps(self.schema.to_dict(), indent=2), encoding="utf-8")
        paths["schema_path"] = sp.name

        mp = model_dir / f"{self.name}_metrics.json"
        mp.write_text(json.dumps(self.metrics, indent=2, default=str), encoding="utf-8")
        paths["metrics_path"] = mp.name

        return paths

    @classmethod
    def load(
        cls, model_dir: str | Path, *, manifest_entry: Mapping[str, Any]
    ) -> "SpecialistModel":
        model_dir = Path(model_dir)
        name = str(manifest_entry["name"])

        binary_pipeline = joblib.load(model_dir / manifest_entry["binary_path"])
        attack_pipeline = None
        if manifest_entry.get("attack_path"):
            ap = model_dir / manifest_entry["attack_path"]
            if ap.exists():
                attack_pipeline = joblib.load(ap)

        preprocessor = None
        if manifest_entry.get("preprocessor_path"):
            pp = model_dir / manifest_entry["preprocessor_path"]
            if pp.exists():
                try:
                    preprocessor = joblib.load(pp)
                except Exception:
                    preprocessor = None

        schema = FeatureSchema.from_dict(
            json.loads(
                (model_dir / manifest_entry["schema_path"]).read_text(encoding="utf-8")
            )
        )

        metrics: Dict[str, Any] = {}
        if manifest_entry.get("metrics_path"):
            mp = model_dir / manifest_entry["metrics_path"]
            if mp.exists():
                try:
                    metrics = json.loads(mp.read_text(encoding="utf-8"))
                except Exception:
                    metrics = {}

        inst = cls(
            name=name,
            binary_pipeline=binary_pipeline,
            attack_pipeline=attack_pipeline,
            preprocessor=preprocessor,
            schema=schema,
            metrics=metrics,
        )
        _LOG.debug(
            "specialist threshold map: name=%s mode=%s threshold=%s",
            inst.name,
            inst.threshold_mode,
            inst.threshold,
        )
        return inst
