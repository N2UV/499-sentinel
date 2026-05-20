from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from .schema import ClassificationResult
from .training_pipeline import ThreatClassifier, _classifier_importances


class MalwareClassifier:

    def __init__(self, model_dir: str = "models") -> None:
        self._tc = ThreatClassifier.load(model_dir)
        if self._tc.binary_pipeline is None:
            raise RuntimeError(
                f"No trained binary classifier found in '{model_dir}'. "
                "Run train_with_real_data.py first."
            )
        self._expected_cols: List[str] = self._tc.metadata.get(
            "numeric_features", []
        ) + self._tc.metadata.get("categorical_features", [])
        self._threshold, self._threshold_mode = self._load_tuned_threshold(
            Path(model_dir)
        )

    @property
    def threshold(self) -> float:
        return self._threshold

    @property
    def threshold_mode(self) -> str:
        return self._threshold_mode

    def classify(self, X: pd.DataFrame) -> List[ClassificationResult]:
        X = self._ensure_columns(X)

        proba = self._tc.binary_pipeline.predict_proba(X)
        classes = list(self._tc.binary_pipeline[-1].classes_)
        pos_idx = classes.index(1)
        thr = float(self._threshold)
        binary_preds = (proba[:, pos_idx] >= thr).astype(int)

        atk_labels: Optional[np.ndarray] = None
        atk_conf: Optional[np.ndarray] = None
        if self._tc.attack_pipeline is not None:
            atk_labels = np.full(len(X), "unknown", dtype=object)
            atk_conf = np.zeros(len(X))
            mal_idx = np.where(binary_preds == 1)[0]
            if len(mal_idx) > 0:
                atk_preds = self._tc.attack_pipeline.predict(X.iloc[mal_idx])
                atk_proba = self._tc.attack_pipeline.predict_proba(X.iloc[mal_idx])
                atk_labels[mal_idx] = atk_preds
                atk_conf[mal_idx] = atk_proba.max(axis=1)

        results: List[ClassificationResult] = []
        for i in range(len(X)):
            results.append(
                ClassificationResult(
                    is_malicious=bool(binary_preds[i] == 1),
                    malicious_probability=float(proba[i, pos_idx]),
                    attack_type=(
                        str(atk_labels[i]) if atk_labels is not None else "unknown"
                    ),
                    attack_type_confidence=(
                        float(atk_conf[i]) if atk_conf is not None else None
                    ),
                    threshold_used=thr,
                    threshold_mode=self._threshold_mode,
                )
            )
        return results

    def classify_single(self, record: Dict[str, Any]) -> ClassificationResult:
        return self.classify(pd.DataFrame([record]))[0]

    def feature_contributions(
        self,
        X: pd.DataFrame,
        top_k: int = 5,
    ) -> List[List[Tuple[str, float]]]:
        X = self._ensure_columns(X)
        pipeline = self._tc.binary_pipeline
        clf = pipeline[-1]

        imp = _classifier_importances(clf)
        if imp is None:
            return [[] for _ in range(len(X))]

        pre = pipeline.named_steps["pre"]
        transformed = pre.transform(X)
        if hasattr(transformed, "toarray"):
            transformed = transformed.toarray()

        try:
            raw_names = list(pre.get_feature_names_out())
        except Exception:
            raw_names = [f"f_{i}" for i in range(transformed.shape[1])]

        names = [n.split("__", 1)[1] if "__" in n else n for n in raw_names]

        all_contribs: List[List[Tuple[str, float]]] = []
        for i in range(len(X)):
            row = np.abs(transformed[i])
            weighted = row * imp
            top_idx = np.argsort(weighted)[::-1][:top_k]
            all_contribs.append(
                [(names[j], float(weighted[j])) for j in top_idx if weighted[j] > 0]
            )
        return all_contribs

    @property
    def expected_features(self) -> List[str]:
        return list(self._expected_cols)

    def _ensure_columns(self, X: pd.DataFrame) -> pd.DataFrame:
        missing = [c for c in self._expected_cols if c not in X.columns]
        if not missing:
            return X
        X = X.copy()
        for col in missing:
            X[col] = np.nan
        return X

    @staticmethod
    def _load_tuned_threshold(model_dir: Path) -> Tuple[float, str]:
        meta_path = Path(model_dir) / "binary_classifier.metadata.json"
        if not meta_path.exists():
            return 0.5, "default"
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return 0.5, "default"
        thresholds = (meta or {}).get("thresholds") or {}
        balanced = thresholds.get("balanced") or {}
        thr = balanced.get("threshold")
        if thr is None:
            return 0.5, "default"
        try:
            return float(thr), "balanced"
        except (TypeError, ValueError):
            return 0.5, "default"
