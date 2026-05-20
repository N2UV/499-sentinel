from __future__ import annotations

import json
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import (
    HistGradientBoostingClassifier,
    RandomForestClassifier,
)
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OrdinalEncoder, RobustScaler, StandardScaler

from .data_loader import LoadedDataset

_RARE_CLASS_MIN_SAMPLES = 200

OLD_PIPELINE_AUDIT = """
AUDIT: Historical label leakage (pre–UNSW baseline)
===================================================

CRITICAL leaks found — four of seven hand-crafted features encoded the label:

  1. confidence (CRITICAL LEAK)
     A helper mapped each severity label to a fixed float bucket
     (e.g. low→0.3 … critical→0.9).  The column duplicated the target.

  2. has_known_actor (CRITICAL LEAK)
     Actor strings flipped between benign placeholders and a synthetic
     threat label — effectively a binary copy of the supervised class.

  3. has_known_malware (CRITICAL LEAK)
     Malware family strings mirrored benign vs attack-type labels with no
     independent measurement signal.

  4. cve_count (HIGH LEAK)
     CVE counts were synthesized from attack categories instead of parsed
     vulnerability metadata tied to the flow.

  5. ioc_weight (LOW RISK — clean)
     Derived from network protocol metadata, not the label.

  6. industry_weight (LOW RISK — clean)
     Derived from protocol/port heuristics, not the label.

  7. days_since_seen (NOISE — not a leak, but useless)
     Synthetic timestamps — pure noise.

WEAK FEATURES / UNRELIABLE LABELS:
  - The four-class severity target mixed analyst opinion with traffic physics.
  - Some datasets inherited labels from filenames rather than per-flow truth.
  - Bulk intel feeds were stamped with a single severity tier.

TRAIN/TEST SPLIT PROBLEMS:
  - Early splits blended correlated rows from the same capture windows.
  - Dataset-level holdouts were missing until the UNSW-only trainer landed.

CLASS IMBALANCE:
  - Rare severity tiers had too few rows for stable macro metrics even with
    balanced weighting.

VERDICT: Multiple engineered columns leaked the supervised signal. Reported
         perfect metrics reflected memorisation, not generalisation.
""".strip()


def print_class_distribution(y: np.ndarray, name: str = "Dataset") -> None:
    counts = Counter(y if isinstance(y, list) else y.tolist())
    total = len(y)
    print(f"\n  {name} class distribution ({total:,} total):")
    for cls in sorted(counts, key=str):
        n = counts[cls]
        pct = 100.0 * n / total
        warn = "  << very few samples" if n < 30 else ""
        print(f"    {str(cls):>20s}: {n:>8,} ({pct:5.1f}%){warn}")
    majority = max(counts.values()) / total * 100
    if majority > 85:
        print(
            f"  WARNING: majority class is {majority:.1f}% "
            "-- risk of majority-class bias"
        )


def evaluate_model(
    pipeline: Pipeline,
    X_test: pd.DataFrame,
    y_test: np.ndarray,
    name: str,
    is_binary: bool = True,
) -> Dict[str, Any]:
    y_pred = pipeline.predict(X_test)
    metrics: Dict[str, Any] = {
        "model": name,
        "report": classification_report(y_test, y_pred, zero_division=0),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
        "macro_f1": float(f1_score(y_test, y_pred, average="macro", zero_division=0)),
        "weighted_f1": float(
            f1_score(y_test, y_pred, average="weighted", zero_division=0)
        ),
    }

    if is_binary:
        try:
            proba = pipeline.predict_proba(X_test)
            classes = list(pipeline[-1].classes_)
            pos_idx = classes.index(1)
            y_score = proba[:, pos_idx]
            metrics["roc_auc"] = float(roc_auc_score(y_test, y_score))
            metrics["pr_auc"] = float(average_precision_score(y_test, y_score))
        except Exception:
            metrics["roc_auc"] = None
            metrics["pr_auc"] = None

    return metrics


def _classifier_importances(clf: Any) -> Optional[np.ndarray]:
    if hasattr(clf, "feature_importances_"):
        return np.asarray(clf.feature_importances_, dtype=float)
    if hasattr(clf, "coef_"):
        raw = np.abs(clf.coef_)
        return raw.mean(axis=0) if raw.ndim > 1 else raw.ravel()
    if hasattr(clf, "calibrated_classifiers_"):
        fold_imps: List[np.ndarray] = []
        for fold in clf.calibrated_classifiers_:
            base = getattr(fold, "estimator", None) or getattr(
                fold, "base_estimator", None
            )
            if base is None:
                continue
            inner = _classifier_importances(base)
            if inner is not None:
                fold_imps.append(inner)
        if fold_imps:
            return np.mean(fold_imps, axis=0)
    return None


def feature_importance(
    pipeline: Pipeline, feature_names: List[str]
) -> List[Tuple[str, float]]:
    imp = _classifier_importances(pipeline[-1])
    if imp is None:
        return []

    try:
        names = list(pipeline.named_steps["pre"].get_feature_names_out())
    except Exception:
        names = feature_names[: len(imp)]

    if len(names) != len(imp):
        names = [f"feature_{i}" for i in range(len(imp))]

    return sorted(zip(names, imp.tolist()), key=lambda t: t[1], reverse=True)


def _collapse_rare_classes(
    y: np.ndarray,
    min_samples: int = _RARE_CLASS_MIN_SAMPLES,
    *,
    top_n: Optional[int] = None,
) -> Tuple[np.ndarray, Dict[str, int], float]:
    counts = Counter(y.tolist() if hasattr(y, "tolist") else list(y))
    if top_n is not None and top_n > 0:
        keep = {cls for cls, _ in counts.most_common(top_n)}
        absorbed = {cls: n for cls, n in counts.items() if cls not in keep}
    else:
        keep = {cls for cls, n in counts.items() if n >= min_samples}
        absorbed = {cls: n for cls, n in counts.items() if n < min_samples}

    total = sum(counts.values()) or 1
    absorbed_n = sum(absorbed.values())
    coverage = 1.0 - absorbed_n / total

    if not absorbed:
        return np.asarray(y), {}, 1.0

    absorbed_set = set(absorbed.keys())
    collapsed = np.array(
        ["other" if v in absorbed_set else v for v in y],
        dtype=object,
    )
    return collapsed, absorbed, coverage


def tune_threshold(
    pipeline: Pipeline,
    X_val: pd.DataFrame,
    y_val: np.ndarray,
    *,
    min_recall: float = 0.80,
    grid: Optional[np.ndarray] = None,
    pos_label: Any = 1,
) -> Dict[str, Any]:
    if grid is None:
        grid = np.round(np.arange(0.05, 0.96, 0.01), 2)

    proba = pipeline.predict_proba(X_val)
    classes = list(pipeline[-1].classes_)
    try:
        pos_idx = classes.index(pos_label)
    except ValueError:
        pos_idx = int(np.argmax([str(c) == str(pos_label) for c in classes]))
    scores = proba[:, pos_idx]
    y_val = np.asarray(y_val)

    grid_rows: List[Dict[str, float]] = []
    for thr in grid:
        preds = (scores >= thr).astype(int)
        if not np.any(preds) and not np.any(1 - preds):
            continue
        p, r, f, _ = precision_recall_fscore_support(
            y_val,
            preds,
            labels=[pos_label],
            zero_division=0,
        )
        macro_f1 = f1_score(y_val, preds, average="macro", zero_division=0)
        grid_rows.append(
            {
                "threshold": float(thr),
                "malicious_precision": float(p[0]),
                "malicious_recall": float(r[0]),
                "malicious_f1": float(f[0]),
                "macro_f1": float(macro_f1),
            }
        )

    if not grid_rows:
        return {"grid": [], "balanced": None, "high_recall": None, "default": None}

    balanced = max(grid_rows, key=lambda r: r["macro_f1"])
    high_recall_candidates = [
        r for r in grid_rows if r["malicious_recall"] >= min_recall
    ]
    high_recall = (
        min(high_recall_candidates, key=lambda r: r["threshold"])
        if high_recall_candidates
        else max(grid_rows, key=lambda r: r["malicious_recall"])
    )
    default_preds = (scores >= 0.5).astype(int)
    p, r, f, _ = precision_recall_fscore_support(
        y_val,
        default_preds,
        labels=[pos_label],
        zero_division=0,
    )
    default = {
        "threshold": 0.5,
        "malicious_precision": float(p[0]),
        "malicious_recall": float(r[0]),
        "malicious_f1": float(f[0]),
        "macro_f1": float(
            f1_score(y_val, default_preds, average="macro", zero_division=0)
        ),
    }

    return {
        "grid": grid_rows,
        "balanced": balanced,
        "high_recall": high_recall,
        "default": default,
        "min_recall_target": float(min_recall),
        "high_recall_feasible": bool(high_recall_candidates),
    }


def print_threshold_summary(tuning: Dict[str, Any]) -> None:
    if not tuning or not tuning.get("balanced"):
        print("  [skip] threshold tuning -- no valid grid rows")
        return

    def _row(label: str, r: Optional[Dict[str, float]]) -> str:
        if not r:
            return f"    {label:<16s} -- unavailable"
        return (
            f"    {label:<16s} thr={r['threshold']:.2f}  "
            f"precision={r['malicious_precision']:.3f}  "
            f"recall={r['malicious_recall']:.3f}  "
            f"f1={r['malicious_f1']:.3f}  "
            f"macro_f1={r['macro_f1']:.3f}"
        )

    print("\n  Threshold tuning -- malicious-class operating points:")
    print(_row("default(0.5)", tuning.get("default")))
    print(_row("balanced", tuning.get("balanced")))
    print(_row("high_recall", tuning.get("high_recall")))
    if not tuning.get("high_recall_feasible", True):
        print(
            f"    WARNING: target recall >= "
            f"{tuning.get('min_recall_target', 0.8):.2f} was NOT reached at any "
            "threshold.  Reporting the threshold with maximum recall instead."
        )


def fit_silenced(pipe: Pipeline, X: pd.DataFrame, y: np.ndarray) -> int:
    import warnings as _warnings
    from sklearn.exceptions import ConvergenceWarning as _ConvergenceWarning

    with _warnings.catch_warnings(record=True) as caught:
        _warnings.simplefilter("always", _ConvergenceWarning)
        pipe.fit(X, y)
    return sum(1 for w in caught if issubclass(w.category, _ConvergenceWarning))


def _calibrate_pipeline(
    pipeline: Pipeline,
    *,
    cv: int = 3,
    method: str = "isotonic",
) -> Pipeline:
    pre = pipeline.named_steps["pre"]
    base_clf = pipeline.named_steps["clf"]
    return Pipeline(
        [
            ("pre", pre),
            ("clf", CalibratedClassifierCV(base_clf, method=method, cv=cv)),
        ]
    )


def _print_probability_histogram(
    proba: np.ndarray,
    label: str = "P(malicious) on test split",
) -> None:
    bins = [0.0, 0.05, 0.20, 0.40, 0.60, 0.80, 0.95, 1.0]
    hist, _ = np.histogram(proba, bins=bins)
    total = max(int(hist.sum()), 1)
    print(f"\n  Calibration histogram -- {label}:")
    for left, right, n in zip(bins[:-1], bins[1:], hist):
        pct = 100.0 * int(n) / total
        bar = "#" * max(0, int(pct / 2))
        print(f"    [{left:0.2f}, {right:0.2f})  {int(n):>7,}  {pct:5.1f}%  {bar}")
    interior = int(np.sum((proba > 0.05) & (proba < 0.95)))
    interior_pct = 100.0 * interior / total
    if interior_pct < 5.0:
        print(
            f"  WARNING: only {interior_pct:.1f}% of probabilities fall in "
            "(0.05, 0.95) -- model is over-confident.  Consider re-running "
            "with --random-state changed or check for residual leakage."
        )


def build_preprocessor(
    numeric_cols: List[str],
    categorical_cols: List[str],
    *,
    scaler: str = "robust",
    add_missing_indicator: bool = True,
) -> ColumnTransformer:
    scaler_cls: Any
    if scaler == "robust":
        scaler_cls = RobustScaler()
    elif scaler == "standard":
        scaler_cls = StandardScaler()
    else:
        raise ValueError(f"Unknown scaler '{scaler}'. Use 'robust' or 'standard'.")

    transformers: list = []
    if numeric_cols:
        transformers.append(
            (
                "num",
                Pipeline(
                    [
                        (
                            "imputer",
                            SimpleImputer(
                                strategy="median",
                                add_indicator=bool(add_missing_indicator),
                            ),
                        ),
                        ("scaler", scaler_cls),
                    ]
                ),
                numeric_cols,
            )
        )
    if categorical_cols:
        transformers.append(
            (
                "cat",
                Pipeline(
                    [
                        (
                            "imputer",
                            SimpleImputer(
                                strategy="constant", fill_value="__missing__"
                            ),
                        ),
                        (
                            "encoder",
                            OrdinalEncoder(
                                handle_unknown="use_encoded_value",
                                unknown_value=-1,
                            ),
                        ),
                    ]
                ),
                categorical_cols,
            )
        )
    return ColumnTransformer(transformers=transformers, remainder="drop")


def drop_degenerate_columns(
    X: pd.DataFrame,
    *,
    max_missing: float = 0.95,
    split_masks: Optional[Dict[str, np.ndarray]] = None,
) -> Tuple[pd.DataFrame, List[Tuple[str, str]]]:
    dropped: List[Tuple[str, str]] = []
    keep: List[str] = []
    n = max(len(X), 1)
    for col in X.columns:
        series = X[col]
        non_nan = int(series.notna().sum())
        if non_nan == 0:
            dropped.append((col, "all NaN"))
            continue
        missing_ratio = 1.0 - non_nan / n
        if missing_ratio > max_missing:
            dropped.append((col, f">{max_missing:.0%} missing ({missing_ratio:.2%})"))
            continue
        unique_count = int(series.dropna().nunique())
        if unique_count <= 1:
            dropped.append((col, "constant"))
            continue
        if split_masks:
            fatal_split: Optional[str] = None
            for name, mask in split_masks.items():
                if mask is None or not np.any(mask):
                    continue
                if int(series[mask].notna().sum()) == 0:
                    fatal_split = name
                    break
            if fatal_split:
                dropped.append((col, f"100% NaN in '{fatal_split}' split"))
                continue
        keep.append(col)
    return X.loc[:, keep].copy(), dropped


def _make_hgb(random_state: int) -> HistGradientBoostingClassifier:
    try:
        return HistGradientBoostingClassifier(
            max_iter=300,
            random_state=random_state,
            class_weight="balanced",
        )
    except TypeError:
        return HistGradientBoostingClassifier(max_iter=300, random_state=random_state)


def _candidate_pipelines(
    preprocessor: ColumnTransformer,
    random_state: int,
) -> Dict[str, Pipeline]:
    return {
        "logistic_regression": Pipeline(
            [
                ("pre", clone(preprocessor)),
                (
                    "clf",
                    LogisticRegression(
                        class_weight="balanced",
                        max_iter=5000,
                        random_state=random_state,
                        solver="lbfgs",
                    ),
                ),
            ]
        ),
        "random_forest": Pipeline(
            [
                ("pre", clone(preprocessor)),
                (
                    "clf",
                    RandomForestClassifier(
                        n_estimators=300,
                        class_weight="balanced",
                        random_state=random_state,
                        n_jobs=-1,
                    ),
                ),
            ]
        ),
        "hist_gradient_boosting": Pipeline(
            [
                ("pre", clone(preprocessor)),
                ("clf", _make_hgb(random_state)),
            ]
        ),
    }


def _fmt(val: Any) -> str:
    if val is None:
        return "   --   "
    if isinstance(val, float):
        return f"{val:.4f}"
    return str(val)


def _print_metrics(name: str, m: Dict[str, Any], is_binary: bool) -> None:
    s = f"    {name}: macro_f1={m['macro_f1']:.4f}  weighted_f1={m['weighted_f1']:.4f}"
    if is_binary:
        roc = m.get("roc_auc")
        pr = m.get("pr_auc")
        if roc is not None:
            s += f"  roc_auc={roc:.4f}"
        if pr is not None:
            s += f"  pr_auc={pr:.4f}"
    print(s)


class ThreatClassifier:

    def __init__(self, model_dir: str = "models", random_state: int = 42):
        self.model_dir = Path(model_dir)
        self.model_dir.mkdir(parents=True, exist_ok=True)
        self.random_state = random_state
        self.binary_pipeline: Optional[Pipeline] = None
        self.attack_pipeline: Optional[Pipeline] = None
        self.metadata: Dict[str, Any] = {}

    def _compare_models(
        self,
        X: pd.DataFrame,
        y: np.ndarray,
        num_c: List[str],
        cat_c: List[str],
        *,
        test_size: float,
        is_binary: bool,
        verbose: bool = True,
        split_mask: Optional[np.ndarray] = None,
        scaler: str = "robust",
    ) -> Tuple[str, Dict[str, Any], Dict[str, Dict[str, Any]]]:
        pre = build_preprocessor(
            [c for c in num_c if c in X.columns],
            [c for c in cat_c if c in X.columns],
            scaler=scaler,
        )

        if split_mask is not None:
            mask = np.asarray(split_mask, dtype=bool)
            X_tr = X[mask].reset_index(drop=True)
            X_te = X[~mask].reset_index(drop=True)
            y_tr = np.asarray(y)[mask]
            y_te = np.asarray(y)[~mask]
            if verbose:
                print(
                    f"    Native train/test split: "
                    f"train={len(X_tr):,}  test={len(X_te):,}"
                )
        else:
            unique_vals, val_counts = np.unique(y, return_counts=True)
            rare = set(unique_vals[val_counts < 2])
            if rare:
                keep = np.array([v not in rare for v in y])
                X_s = X[keep].reset_index(drop=True)
                y_s = y[keep]
                if verbose:
                    print(
                        f"    Dropped {int((~keep).sum())} rows with <2 samples: {rare}"
                    )
            else:
                X_s, y_s = X, y

            sss = StratifiedShuffleSplit(
                n_splits=1, test_size=test_size, random_state=self.random_state
            )
            train_idx, test_idx = next(sss.split(X_s, y_s))
            X_tr, X_te = X_s.iloc[train_idx], X_s.iloc[test_idx]
            y_tr, y_te = y_s[train_idx], y_s[test_idx]

        candidates = _candidate_pipelines(pre, self.random_state)
        results: Dict[str, Dict[str, Any]] = {}

        for name, pipe in candidates.items():
            try:
                suppressed = fit_silenced(pipe, X_tr, y_tr)
                m = evaluate_model(pipe, X_te, y_te, name, is_binary)
                results[name] = m
                if verbose:
                    _print_metrics(name, m, is_binary)
                    if suppressed:
                        print(
                            f"      {name}: convergence warnings suppressed "
                            f"({suppressed})"
                        )
            except Exception as exc:
                if verbose:
                    print(f"    {name}: FAILED -- {exc}")

        if not results:
            raise RuntimeError("All candidate models failed to train.")

        best_name = max(
            results,
            key=lambda n: (
                results[n]["macro_f1"],
                results[n].get("pr_auc") or 0,
            ),
        )
        return best_name, results[best_name], results

    def _run_task(
        self,
        X: pd.DataFrame,
        y: np.ndarray,
        source_names: np.ndarray,
        numeric_cols: List[str],
        categorical_cols: List[str],
        *,
        holdout_source: Optional[str],
        test_size: float,
        is_binary: bool,
        split_mask: Optional[np.ndarray] = None,
        scaler: str = "robust",
    ) -> Tuple[Pipeline, Dict[str, Any], List[str], List[Tuple[str, float]]]:
        lines: List[str] = []
        num_c = [c for c in numeric_cols if c in X.columns]
        cat_c = [c for c in categorical_cols if c in X.columns]

        if split_mask is not None:
            print(
                "\n  Native train/test split from the source CSVs "
                f"(train={int(split_mask.sum()):,}, "
                f"test={int((~split_mask).sum()):,})"
            )
        else:
            print(f"\n  Stratified random split (test_size={test_size})")
        best_name, best_metrics, _ = self._compare_models(
            X,
            y,
            num_c,
            cat_c,
            test_size=test_size,
            is_binary=is_binary,
            split_mask=split_mask,
            scaler=scaler,
        )
        print(
            f"\n  >> Best model: {best_name}  (macro_f1={best_metrics['macro_f1']:.4f})"
        )

        lines.append(f"\n{'=' * 70}")
        lines.append(f"Stratified random split | best: {best_name}")
        lines.append(best_metrics["report"])

        if holdout_source:
            ho_mask = source_names == holdout_source
            if ho_mask.any() and (~ho_mask).any():
                print(f"\n  Dataset-level holdout (source='{holdout_source}')")
                X_htr = X[~ho_mask].reset_index(drop=True)
                y_htr = y[~ho_mask]
                X_hte = X[ho_mask].reset_index(drop=True)
                y_hte = y[ho_mask]
                print(f"    Train: {len(X_htr):,} | Test: {len(X_hte):,}")

                ho_pre = build_preprocessor(num_c, cat_c, scaler=scaler)
                ho_pipe = _candidate_pipelines(ho_pre, self.random_state)[best_name]
                fit_silenced(ho_pipe, X_htr, y_htr)
                ho_m = evaluate_model(ho_pipe, X_hte, y_hte, best_name, is_binary)
                _print_metrics(f"{best_name} (holdout)", ho_m, is_binary)
                print(f"\n{ho_m['report']}")

                lines.append(f"\n{'=' * 70}")
                lines.append(f"Dataset holdout ({holdout_source}) | {best_name}")
                lines.append(f"Train: {len(X_htr):,} | Test: {len(X_hte):,}")
                lines.append(ho_m["report"])
            else:
                print(
                    f"    [skip] holdout source '{holdout_source}' "
                    "is empty or the only source"
                )

        if split_mask is not None:
            train_only_mask = np.asarray(split_mask, dtype=bool)
            X_prod = X[train_only_mask].reset_index(drop=True)
            y_prod = np.asarray(y)[train_only_mask]
            print(
                f"\n  Retraining {best_name} on the native TRAIN split "
                f"({len(X_prod):,} rows) ..."
            )
        else:
            X_prod, y_prod = X, y
            print(
                f"\n  Retraining {best_name} on all {len(X):,} rows for production ..."
            )
        prod_pre = build_preprocessor(num_c, cat_c, scaler=scaler)
        prod_pipe = _candidate_pipelines(prod_pre, self.random_state)[best_name]

        if is_binary:

            prod_pipe = _calibrate_pipeline(prod_pipe, cv=3, method="isotonic")
            print(
                f"  Calibrated {best_name} with CalibratedClassifierCV(method='isotonic', cv=3)."
            )

        fit_silenced(prod_pipe, X_prod, y_prod)

        if is_binary:
            try:
                if split_mask is not None:
                    test_only_mask = ~np.asarray(split_mask, dtype=bool)
                    X_hist = X[test_only_mask].reset_index(drop=True)
                else:
                    sss_hist = StratifiedShuffleSplit(
                        n_splits=1,
                        test_size=min(0.2, max(0.05, 5_000 / max(len(X_prod), 1))),
                        random_state=self.random_state + 1,
                    )
                    _, hist_idx = next(sss_hist.split(X_prod, y_prod))
                    X_hist = X_prod.iloc[hist_idx]
                proba = prod_pipe.predict_proba(X_hist)
                pos_idx = list(prod_pipe[-1].classes_).index(1)
                _print_probability_histogram(proba[:, pos_idx])
            except Exception as exc:
                print(f"  [skip] calibration histogram: {exc}")

        fi = feature_importance(prod_pipe, num_c + cat_c)

        return prod_pipe, best_metrics, lines, fi

    def train(
        self,
        dataset: LoadedDataset,
        *,
        holdout_source: Optional[str] = None,
        test_size: float = 0.3,
        skip_attack_type: bool = False,
        scaler: str = "robust",
    ) -> Dict[str, Any]:
        report_parts: List[str] = []

        split_mask = getattr(dataset, "split_mask", None)

        if holdout_source is None:
            source_counts = Counter(dataset.source_names.tolist())
            if len(source_counts) >= 2:
                holdout_source = max(source_counts, key=source_counts.get)
                print(
                    f"\n  No --holdout-source given; defaulting to "
                    f"'{holdout_source}' ({source_counts[holdout_source]:,} rows)."
                )

        print("\n" + "=" * 70)
        print("TASK 1: Binary Classification  (benign vs malicious)")
        print("=" * 70)
        print_class_distribution(dataset.y_binary, "Binary labels")

        best_bin, bin_metrics, bin_lines, bin_fi = self._run_task(
            dataset.X,
            dataset.y_binary,
            dataset.source_names,
            dataset.numeric_columns,
            dataset.categorical_columns,
            holdout_source=holdout_source,
            test_size=test_size,
            is_binary=True,
            split_mask=split_mask,
            scaler=scaler,
        )
        self.binary_pipeline = best_bin
        joblib.dump(best_bin, self.model_dir / "binary_classifier.joblib")
        (self.model_dir / "binary_classifier.metadata.json").write_text(
            json.dumps(bin_metrics, indent=2, default=str), encoding="utf-8"
        )
        report_parts.extend(bin_lines)

        if not skip_attack_type:
            mal_mask = dataset.y_binary == 1
            unique_atk = set(dataset.y_attack_type[mal_mask]) - {"benign"}
            if len(unique_atk) >= 2:
                print("\n" + "=" * 70)
                print("TASK 2: Attack-Type Classification  (malicious only)")
                print("=" * 70)

                X_mal = dataset.X[mal_mask].reset_index(drop=True)
                y_mal_raw = dataset.y_attack_type[mal_mask]
                src_mal = dataset.source_names[mal_mask]
                split_mal = (
                    np.asarray(split_mask)[mal_mask] if split_mask is not None else None
                )
                print_class_distribution(y_mal_raw, "Attack types (raw)")

                y_mal, absorbed, coverage = _collapse_rare_classes(
                    y_mal_raw,
                    min_samples=_RARE_CLASS_MIN_SAMPLES,
                )
                if absorbed:
                    print(
                        f"\n  Collapsing {len(absorbed)} rare classes "
                        f"(< {_RARE_CLASS_MIN_SAMPLES} samples) into 'other' "
                        f"(coverage ratio after merge = {coverage:.2%}):"
                    )
                    for cls, n in sorted(absorbed.items(), key=lambda t: t[1]):
                        print(f"    {cls!s:>20s}: {n:>6,} samples")
                    print_class_distribution(y_mal, "Attack types (after merge)")

                best_atk, atk_metrics, atk_lines, atk_fi = self._run_task(
                    X_mal,
                    y_mal,
                    src_mal,
                    dataset.numeric_columns,
                    dataset.categorical_columns,
                    holdout_source=holdout_source,
                    test_size=test_size,
                    is_binary=False,
                    split_mask=split_mal,
                    scaler=scaler,
                )
                self.attack_pipeline = best_atk
                joblib.dump(best_atk, self.model_dir / "attack_classifier.joblib")
                (self.model_dir / "attack_classifier.metadata.json").write_text(
                    json.dumps(atk_metrics, indent=2, default=str), encoding="utf-8"
                )
                report_parts.extend(atk_lines)
            else:
                atk_fi = []
                print(
                    "\n  [skip] Fewer than 2 attack types "
                    "-- skipping attack-type classifier"
                )
        else:
            atk_fi = []

        self.metadata = {
            "run_id": str(uuid.uuid4()),
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "total_samples": int(len(dataset.y_binary)),
            "numeric_features": dataset.numeric_columns,
            "categorical_features": dataset.categorical_columns,
            "holdout_source": holdout_source,
            "sources": sorted(set(dataset.source_names.tolist())),
            "binary_best_model": bin_metrics.get("model"),
            "binary_macro_f1": bin_metrics.get("macro_f1"),
        }
        summary_path = self.model_dir / "training_summary.json"
        summary_path.write_text(
            json.dumps(self.metadata, indent=2, default=str), encoding="utf-8"
        )

        fi_path = self.model_dir / "feature_importance.json"
        fi_payload = {
            "binary_best_model": bin_metrics.get("model"),
            "binary_top_features": [
                {"name": n, "importance": round(v, 6)} for n, v in bin_fi[:25]
            ],
            "attack_best_model": (
                atk_metrics.get("model")
                if not skip_attack_type and self.attack_pipeline is not None
                else None
            ),
            "attack_top_features": [
                {"name": n, "importance": round(v, 6)} for n, v in atk_fi[:25]
            ],
            "note": (
                "Internal debugging artifact. Not for analyst-facing output. "
                "Human-readable explanations are produced by the explainer module."
            ),
        }
        fi_path.write_text(
            json.dumps(fi_payload, indent=2, default=str), encoding="utf-8"
        )

        report_text = "\n".join(report_parts)
        report_path = self.model_dir / "evaluation_report.txt"
        report_path.write_text(report_text, encoding="utf-8")

        print("\n" + "=" * 70)
        print("TRAINING COMPLETE")
        print("=" * 70)
        print(f"  Binary model  -> {self.model_dir / 'binary_classifier.joblib'}")
        if self.attack_pipeline:
            print(f"  Attack model  -> {self.model_dir / 'attack_classifier.joblib'}")
        print(f"  Summary       -> {summary_path}")
        print(f"  Full report   -> {report_path}")

        return self.metadata

    def risk_score(self, X: pd.DataFrame) -> np.ndarray:
        if self.binary_pipeline is None:
            raise RuntimeError("Binary model not trained. Call train() first.")
        proba = self.binary_pipeline.predict_proba(X)
        classes = list(self.binary_pipeline[-1].classes_)
        pos = classes.index(1)
        return np.round(proba[:, pos] * 100, 1)

    def predict(self, X: pd.DataFrame) -> Dict[str, np.ndarray]:
        if self.binary_pipeline is None:
            raise RuntimeError("Binary model not trained. Call train() first.")
        out: Dict[str, np.ndarray] = {
            "binary": self.binary_pipeline.predict(X),
            "risk_score": self.risk_score(X),
        }
        if self.attack_pipeline is not None:
            atk = np.full(len(X), "benign", dtype=object)
            mal_idx = np.where(out["binary"] == 1)[0]
            if len(mal_idx) > 0:
                atk[mal_idx] = self.attack_pipeline.predict(X.iloc[mal_idx])
            out["attack_type"] = atk
        return out

    @classmethod
    def load(cls, model_dir: str) -> ThreatClassifier:
        tc = cls(model_dir=model_dir)
        bp = tc.model_dir / "binary_classifier.joblib"
        if bp.exists():
            tc.binary_pipeline = joblib.load(bp)
        ap = tc.model_dir / "attack_classifier.joblib"
        if ap.exists():
            tc.attack_pipeline = joblib.load(ap)
        sp = tc.model_dir / "training_summary.json"
        if sp.exists():
            tc.metadata = json.loads(sp.read_text(encoding="utf-8"))
        return tc
