from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd


@dataclass
class FeatureCompatibilityReport:

    per_source_columns: Dict[str, List[str]] = field(default_factory=dict)
    intersection: List[str] = field(default_factory=list)
    union: List[str] = field(default_factory=list)
    source_only: Dict[str, List[str]] = field(default_factory=dict)
    fully_missing_per_source: Dict[str, List[str]] = field(default_factory=dict)
    dropped_columns: List[Tuple[str, str]] = field(default_factory=list)
    kept_columns: List[str] = field(default_factory=list)
    total_samples: int = 0

    def to_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload["dropped_columns"] = [
            {"column": c, "reason": r} for c, r in self.dropped_columns
        ]
        return payload

    def print_summary(self, *, max_list: int = 10) -> None:
        print(
            f"\n  Sources found: {len(self.per_source_columns)}  "
            f"|  Total samples: {self.total_samples:,}"
        )
        for src, cols in self.per_source_columns.items():
            print(f"    {src:<15s} -> {len(cols):>4d} columns usable")
        print(f"\n  Intersection (usable everywhere): {len(self.intersection)} columns")
        print(f"  Union (any source):               {len(self.union)} columns")
        for src, cols in self.source_only.items():
            if cols:
                preview = ", ".join(cols[:max_list])
                more = (
                    "" if len(cols) <= max_list else f", (+{len(cols) - max_list} more)"
                )
                print(f"  Only in {src}: {len(cols):>4d}  [{preview}{more}]")
        for src, cols in self.fully_missing_per_source.items():
            if cols:
                preview = ", ".join(cols[:max_list])
                more = (
                    "" if len(cols) <= max_list else f", (+{len(cols) - max_list} more)"
                )
                print(f"  Missing in {src}: {len(cols):>4d}  [{preview}{more}]")
        if self.dropped_columns:
            print(
                f"\n  Columns dropped for cross-dataset use: {len(self.dropped_columns)}"
            )
            by_reason: Dict[str, int] = Counter(r for _, r in self.dropped_columns)
            for reason, n in sorted(by_reason.items(), key=lambda t: -t[1]):
                print(f"    {reason:<40s} -> {n:>4d} columns")
        print(f"  Columns kept:                          {len(self.kept_columns)}")


def _column_is_available_in(
    series: pd.Series,
    *,
    min_non_nan: int = 1,
) -> bool:
    if series is None or len(series) == 0:
        return False
    return int(series.notna().sum()) >= min_non_nan


def build_common_feature_matrix(
    X: pd.DataFrame,
    sources: np.ndarray,
    *,
    min_non_nan_per_source: int = 1,
) -> Tuple[pd.DataFrame, List[str], FeatureCompatibilityReport]:
    report = FeatureCompatibilityReport(total_samples=int(len(X)))
    per_source_cols: Dict[str, set] = {}

    unique_sources = sorted({str(s) for s in np.unique(sources)})
    for src in unique_sources:
        mask = sources == src
        sub = X.loc[mask]
        avail: set = set()
        for col in X.columns:
            if _column_is_available_in(sub[col], min_non_nan=min_non_nan_per_source):
                avail.add(col)
        per_source_cols[src] = avail
        report.per_source_columns[src] = sorted(avail)

    all_cols = set(X.columns)
    intersection = (
        set.intersection(*per_source_cols.values()) if per_source_cols else set()
    )
    union = set.union(*per_source_cols.values()) if per_source_cols else set()
    report.intersection = sorted(intersection)
    report.union = sorted(union)

    for src, cols in per_source_cols.items():
        others = set()
        for osrc, ocols in per_source_cols.items():
            if osrc != src:
                others |= ocols
        report.source_only[src] = sorted(cols - others)
        report.fully_missing_per_source[src] = sorted(others - cols)

    for col in all_cols:
        if col in intersection:
            continue
        missing_in = [s for s, c in per_source_cols.items() if col not in c]
        reason = f"not present in {len(missing_in)} source(s): " + ", ".join(missing_in)
        report.dropped_columns.append((col, reason))

    report.kept_columns = sorted(intersection)
    X_common = X.loc[:, report.kept_columns].copy()
    return X_common, report.kept_columns, report


def per_dataset_stats(
    X: pd.DataFrame,
    y_bin: np.ndarray,
    y_atk: np.ndarray,
    sources: np.ndarray,
    *,
    top_attack_classes: int = 5,
) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    unique_sources = sorted({str(s) for s in np.unique(sources)})
    for src in unique_sources:
        mask = sources == src
        if not mask.any():
            continue
        sub_X = X.loc[mask]
        sub_yb = np.asarray(y_bin)[mask]
        sub_ya = np.asarray(y_atk)[mask]
        n = int(len(sub_X))
        n_mal = int((sub_yb == 1).sum())
        nan_rate = float(sub_X.isna().values.mean()) if sub_X.size else 0.0

        atk_counts = Counter(
            c for c, y in zip(sub_ya, sub_yb) if y == 1 and c not in ("benign", "")
        )
        top_atk = [
            {
                "class": cls,
                "count": int(n_cls),
                "pct_of_malicious": round(100.0 * n_cls / max(n_mal, 1), 2),
            }
            for cls, n_cls in atk_counts.most_common(top_attack_classes)
        ]

        out[src] = {
            "rows": n,
            "benign": int(n - n_mal),
            "malicious": n_mal,
            "malicious_ratio": round(n_mal / max(n, 1), 4),
            "overall_nan_rate": round(nan_rate, 4),
            "unique_attack_classes": len(atk_counts),
            "top_attack_classes": top_atk,
        }
    return out


def print_per_dataset_stats(stats: Dict[str, Dict[str, Any]]) -> None:
    print(
        f"\n  {'source':<15s} {'rows':>8s} {'mal%':>7s} {'NaN%':>7s} "
        f"{'#atk':>6s}  top_attacks"
    )
    for src, s in stats.items():
        top = (
            ", ".join(
                f"{t['class']}({t['pct_of_malicious']}%)"
                for t in s["top_attack_classes"][:3]
            )
            or "-"
        )
        print(
            f"  {src:<15s} {s['rows']:>8,d} "
            f"{100.0 * s['malicious_ratio']:>6.2f}% "
            f"{100.0 * s['overall_nan_rate']:>6.2f}% "
            f"{s['unique_attack_classes']:>6d}  {top}"
        )


def _safe_numeric(series: pd.Series) -> np.ndarray:
    return pd.to_numeric(series, errors="coerce").dropna().to_numpy()


def _psi(
    expected: np.ndarray,
    actual: np.ndarray,
    *,
    bins: int = 10,
    eps: float = 1e-6,
) -> float:
    if expected.size < 50 or actual.size < 50:
        return float("nan")
    quantiles = np.linspace(0.0, 1.0, bins + 1)
    edges = np.unique(np.quantile(expected, quantiles))
    if edges.size < 3:
        return float("nan")
    edges[0] = -np.inf
    edges[-1] = np.inf
    e_hist, _ = np.histogram(expected, bins=edges)
    a_hist, _ = np.histogram(actual, bins=edges)
    e_pct = e_hist / max(e_hist.sum(), 1)
    a_pct = a_hist / max(a_hist.sum(), 1)
    e_pct = np.clip(e_pct, eps, None)
    a_pct = np.clip(a_pct, eps, None)
    return float(np.sum((a_pct - e_pct) * np.log(a_pct / e_pct)))


def _wasserstein(
    expected: np.ndarray,
    actual: np.ndarray,
) -> float:
    if expected.size < 10 or actual.size < 10:
        return float("nan")
    try:
        from scipy.stats import wasserstein_distance

        return float(wasserstein_distance(expected, actual))
    except Exception:
        return float("nan")


def drift_report(
    X_train: pd.DataFrame,
    X_test: pd.DataFrame,
    numeric_cols: List[str],
    *,
    top_k: int = 15,
) -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []
    for col in numeric_cols:
        if col not in X_train.columns or col not in X_test.columns:
            continue
        tr = _safe_numeric(X_train[col])
        te = _safe_numeric(X_test[col])
        if tr.size < 50 or te.size < 50:
            continue
        rows.append(
            {
                "column": col,
                "psi": _psi(tr, te),
                "wasserstein": _wasserstein(tr, te),
                "train_mean": float(np.mean(tr)),
                "test_mean": float(np.mean(te)),
                "train_std": float(np.std(tr)),
                "test_std": float(np.std(te)),
            }
        )

    scored = [r for r in rows if not np.isnan(r["psi"])]
    scored.sort(key=lambda r: r["psi"], reverse=True)
    median_psi = (
        float(np.median([r["psi"] for r in scored])) if scored else float("nan")
    )

    return {
        "n_features": len(numeric_cols),
        "n_compared": len(scored),
        "median_psi": median_psi,
        "top_shifted": scored[:top_k],
    }


def print_drift_report(report: Dict[str, Any], *, label: str = "drift") -> None:
    print(
        f"\n  {label} -- compared {report['n_compared']} / {report['n_features']} "
        f"features  |  median PSI = {report['median_psi']:.4f}"
    )
    print(
        f"    {'column':<40s} {'PSI':>8s} {'Wasser':>10s} "
        f"{'train_mean':>12s} {'test_mean':>12s}"
    )
    for r in report["top_shifted"]:
        print(
            f"    {str(r['column'])[:40]:<40s} {r['psi']:>8.4f} "
            f"{r['wasserstein']:>10.4f} {r['train_mean']:>12.4f} "
            f"{r['test_mean']:>12.4f}"
        )


def unseen_classes(
    y_train: np.ndarray,
    y_test: np.ndarray,
) -> Dict[str, Any]:
    train_set = {str(v) for v in np.unique(y_train)}
    test_counts = Counter(str(v) for v in y_test)
    missing_in_train = sorted(c for c in test_counts if c not in train_set)
    missing_in_test = sorted(train_set - set(test_counts.keys()))
    overlap_n = sum(n for c, n in test_counts.items() if c in train_set)
    total = int(np.asarray(y_test).shape[0]) or 1
    return {
        "train_classes": sorted(train_set),
        "test_classes": sorted(test_counts.keys()),
        "missing_in_train": missing_in_train,
        "missing_in_test": missing_in_test,
        "test_class_counts": dict(test_counts),
        "overlap_pct": round(overlap_n / total, 4),
    }


def print_unseen_classes(info: Dict[str, Any], *, label: str = "attack types") -> None:
    print(
        f"\n  {label}: overlap_pct = {info['overlap_pct']:.2%} "
        f"({len(info['train_classes'])} train / {len(info['test_classes'])} test classes)"
    )
    if info["missing_in_train"]:
        print(f"    Classes in holdout but NOT in training: {info['missing_in_train']}")
    if info["missing_in_test"]:
        print(f"    Classes in training but NOT in holdout: {info['missing_in_test']}")


def attach_source_feature(
    X: pd.DataFrame,
    sources: np.ndarray,
    *,
    column: str = "_source",
) -> pd.DataFrame:
    out = X.copy()
    out[column] = np.asarray(sources).astype(str)
    return out
