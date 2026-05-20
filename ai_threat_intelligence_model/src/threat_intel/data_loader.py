from __future__ import annotations

import numpy as np
import pandas as pd
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_LABEL_COLUMNS = frozenset({"label", "attack_cat"})


_ID_COLUMNS = frozenset({"id"})


_UNSW_SOURCE_NAME = "unsw_nb15"


@dataclass
class LoadedDataset:

    X: pd.DataFrame
    y_binary: np.ndarray
    y_attack_type: np.ndarray
    source_names: np.ndarray
    numeric_columns: List[str] = field(default_factory=list)
    categorical_columns: List[str] = field(default_factory=list)
    split_mask: Optional[np.ndarray] = None


def _select_numeric_features(
    df: pd.DataFrame,
) -> Tuple[pd.DataFrame, List[str], List[str]]:
    df = df.copy()
    df.columns = [c.strip() for c in df.columns]

    drop = [
        c for c in df.columns if c.lower() in _LABEL_COLUMNS or c.lower() in _ID_COLUMNS
    ]
    df = df.drop(columns=drop, errors="ignore")

    numeric = df.select_dtypes(include=[np.number])
    dropped_non_numeric = [c for c in df.columns if c not in numeric.columns]

    numeric = numeric.replace([np.inf, -np.inf], np.nan).fillna(0)
    return numeric, list(numeric.columns), dropped_non_numeric


def audit_features(
    X: pd.DataFrame,
    y: np.ndarray,
    numeric_columns: List[str],
) -> Dict[str, Any]:
    audit: Dict[str, Any] = {
        "total_features": X.shape[1],
        "total_samples": len(y),
        "nan_rates": {},
        "constant_cols": [],
        "high_corr": [],
    }

    for col in X.columns:
        nan_frac = float(X[col].isna().mean())
        if nan_frac > 0.10:
            audit["nan_rates"][col] = round(nan_frac, 3)
        if X[col].nunique() <= 1:
            audit["constant_cols"].append(col)

    y_float = None
    try:
        y_float = y.astype(float)
    except (ValueError, TypeError):
        pass

    if y_float is not None:
        for col in numeric_columns:
            if col not in X.columns:
                continue
            series = X[col]
            valid = series.notna()
            if valid.sum() < 100:
                continue
            vals = series[valid].values.astype(float)
            lbl = y_float[valid.values]
            std_v = np.std(vals)
            std_l = np.std(lbl)
            if std_v == 0 or std_l == 0:
                continue
            r = float(np.corrcoef(vals, lbl)[0, 1])
            if abs(r) > 0.85:
                audit["high_corr"].append((col, round(abs(r), 4)))

        audit["high_corr"].sort(key=lambda t: t[1], reverse=True)

    return audit


def print_audit(audit: Dict[str, Any]) -> None:
    print(
        f"\n  Features: {audit['total_features']}  |  Samples: {audit['total_samples']:,}"
    )

    if audit["constant_cols"]:
        print(
            f"  Constant columns (will be ignored by model): {audit['constant_cols']}"
        )
    if audit["nan_rates"]:
        print(f"  Columns with >10% NaN ({len(audit['nan_rates'])}):")
        for col, rate in sorted(
            audit["nan_rates"].items(), key=lambda t: t[1], reverse=True
        )[:10]:
            print(f"    {col}: {rate*100:.1f}%")
    if audit["high_corr"]:
        print("  LEAKAGE WARNING -- features with |r| > 0.85 to label:")
        for col, r in audit["high_corr"]:
            print(f"    {col}: |r|={r:.4f}")
    else:
        print("  Leakage check passed: no feature has |r| > 0.85 with the label.")


class FlowDatasetLoader:

    TRAIN_CSV = "UNSW_NB15_training-set.csv"
    TEST_CSV = "UNSW_NB15_testing-set.csv"

    def __init__(
        self,
        max_samples_per_dataset: Optional[int] = None,
        random_state: int = 42,
    ):

        self.max_samples = max_samples_per_dataset
        self.rng = np.random.RandomState(random_state)

    def _load_split(
        self,
        csv_path: Path,
    ) -> Tuple[pd.DataFrame, np.ndarray, np.ndarray, List[str], List[str]]:
        if not csv_path.exists():
            raise FileNotFoundError(f"UNSW-NB15 CSV not found: {csv_path}")

        df = pd.read_csv(csv_path)
        df.columns = [c.strip() for c in df.columns]

        if "label" not in df.columns:
            raise ValueError(f"{csv_path.name} is missing the required 'label' column")

        y_bin = pd.to_numeric(df["label"], errors="coerce").fillna(0).astype(int).values
        if "attack_cat" in df.columns:
            y_atk_raw = df["attack_cat"].astype(str).str.strip()

            y_atk = np.where(
                (y_bin == 0) | y_atk_raw.str.lower().isin(["normal", "", "nan"]),
                "benign",
                y_atk_raw.str.lower().values,
            )
        else:
            y_atk = np.where(y_bin == 1, "malicious", "benign")

        X, numeric_cols, dropped_non_numeric = _select_numeric_features(df)

        if self.max_samples is not None and len(X) > self.max_samples:
            idx = self.rng.choice(len(X), size=self.max_samples, replace=False)
            idx.sort()
            X = X.iloc[idx].reset_index(drop=True)
            y_bin = y_bin[idx]
            y_atk = y_atk[idx]

        return X, y_bin, y_atk, numeric_cols, dropped_non_numeric

    def load_unsw_nb15_split(
        self,
        datasets_dir: Path,
    ) -> Tuple[LoadedDataset, LoadedDataset]:
        train_path = datasets_dir / self.TRAIN_CSV
        test_path = datasets_dir / self.TEST_CSV

        X_tr, yb_tr, ya_tr, num_tr, dropped_tr = self._load_split(train_path)
        X_te, yb_te, ya_te, _, _ = self._load_split(test_path)

        common_cols = [c for c in X_tr.columns if c in X_te.columns]
        X_tr = X_tr[common_cols]
        X_te = X_te[common_cols]

        if dropped_tr:
            print(
                f"  [data_loader] Dropped {len(dropped_tr)} non-numeric column(s): "
                f"{dropped_tr}"
            )

        src_tr = np.full(len(X_tr), _UNSW_SOURCE_NAME)
        src_te = np.full(len(X_te), _UNSW_SOURCE_NAME)

        train_ds = LoadedDataset(
            X=X_tr,
            y_binary=yb_tr,
            y_attack_type=ya_tr,
            source_names=src_tr,
            numeric_columns=common_cols,
            categorical_columns=[],
            split_mask=np.ones(len(X_tr), dtype=bool),
        )
        test_ds = LoadedDataset(
            X=X_te,
            y_binary=yb_te,
            y_attack_type=ya_te,
            source_names=src_te,
            numeric_columns=common_cols,
            categorical_columns=[],
            split_mask=np.zeros(len(X_te), dtype=bool),
        )
        return train_ds, test_ds

    def load_all(self, datasets_dir: Path) -> LoadedDataset:
        train_ds, test_ds = self.load_unsw_nb15_split(datasets_dir)

        X = pd.concat([train_ds.X, test_ds.X], ignore_index=True)
        y_bin = np.concatenate([train_ds.y_binary, test_ds.y_binary])
        y_atk = np.concatenate([train_ds.y_attack_type, test_ds.y_attack_type])
        source_names = np.concatenate([train_ds.source_names, test_ds.source_names])
        split_mask = np.concatenate(
            [
                np.ones(len(train_ds.X), dtype=bool),
                np.zeros(len(test_ds.X), dtype=bool),
            ]
        )

        print(
            f"  unsw_nb15: {len(X):,} rows  "
            f"(train={len(train_ds.X):,}, test={len(test_ds.X):,}, "
            f"{len(train_ds.numeric_columns)} numeric features)"
        )

        return LoadedDataset(
            X=X,
            y_binary=y_bin,
            y_attack_type=y_atk,
            source_names=source_names,
            numeric_columns=list(train_ds.numeric_columns),
            categorical_columns=[],
            split_mask=split_mask,
        )
