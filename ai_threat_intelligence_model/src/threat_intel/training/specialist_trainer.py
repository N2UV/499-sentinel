from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import joblib
import numpy as np
import pandas as pd

from ..data_loader import LoadedDataset
from ..feature_schema import FeatureSchema
from ..specialist_models import SpecialistModel
from ..training_pipeline import (
    _calibrate_pipeline,
    _candidate_pipelines,
    _collapse_rare_classes,
    _print_probability_histogram,
    build_preprocessor,
    drop_degenerate_columns,
    evaluate_model,
    fit_silenced,
    print_class_distribution,
    print_threshold_summary,
    tune_threshold,
)
from sklearn.model_selection import StratifiedShuffleSplit


def _select_source_rows(
    dataset: LoadedDataset,
    source_name: str,
) -> Optional[Dict[str, Any]]:
    mask = dataset.source_names == source_name
    if not mask.any():
        return None
    X = dataset.X.loc[mask].reset_index(drop=True)
    pruned, dropped = drop_degenerate_columns(X)
    num_c = [c for c in dataset.numeric_columns if c in pruned.columns]
    cat_c = [c for c in dataset.categorical_columns if c in pruned.columns]
    split_mask = getattr(dataset, "split_mask", None)
    source_split = np.asarray(split_mask)[mask] if split_mask is not None else None
    return {
        "X": pruned,
        "y_bin": dataset.y_binary[mask],
        "y_atk": dataset.y_attack_type[mask],
        "numeric_columns": num_c,
        "categorical_columns": cat_c,
        "dropped_columns": dropped,
        "n": int(mask.sum()),
        "split_mask": source_split,
    }


def _train_binary(
    X: pd.DataFrame,
    y: np.ndarray,
    *,
    numeric_cols: List[str],
    categorical_cols: List[str],
    test_size: float,
    random_state: int,
    scaler: str,
    add_missing_indicator: bool,
    threshold_min_recall: float,
    split_mask: Optional[np.ndarray] = None,
) -> Dict[str, Any]:
    if len(np.unique(y)) < 2:
        raise ValueError("binary task needs both classes present")

    if split_mask is not None:
        mask = np.asarray(split_mask, dtype=bool)
        X_tr = X.iloc[np.where(mask)[0]].reset_index(drop=True)
        X_te = X.iloc[np.where(~mask)[0]].reset_index(drop=True)
        y_tr = np.asarray(y)[mask]
        y_te = np.asarray(y)[~mask]
        print(f"      native split: train={len(X_tr):,}  test={len(X_te):,}")
    else:
        sss = StratifiedShuffleSplit(
            n_splits=1,
            test_size=test_size,
            random_state=random_state,
        )
        tr_idx, te_idx = next(sss.split(X, y))
        X_tr, X_te = X.iloc[tr_idx], X.iloc[te_idx]
        y_tr, y_te = y[tr_idx], y[te_idx]

    pre = build_preprocessor(
        numeric_cols,
        categorical_cols,
        scaler=scaler,
        add_missing_indicator=add_missing_indicator,
    )
    candidates = _candidate_pipelines(pre, random_state)
    chosen_name, chosen_metrics, chosen_pipe = None, None, None
    total_suppressed = 0
    for name, pipe in candidates.items():
        try:
            total_suppressed += fit_silenced(pipe, X_tr, y_tr)
            metrics = evaluate_model(pipe, X_te, y_te, name, is_binary=True)
            if (
                chosen_metrics is None
                or metrics["macro_f1"] > chosen_metrics["macro_f1"]
            ):
                chosen_name, chosen_metrics, chosen_pipe = name, metrics, pipe
        except Exception as exc:
            print(f"      {name}: FAILED -- {exc}")

    if chosen_pipe is None:
        raise RuntimeError("every binary candidate failed to fit")

    note = (
        f"  (convergence warnings suppressed: {total_suppressed})"
        if total_suppressed
        else ""
    )
    print(f"      best={chosen_name}  macro_f1={chosen_metrics['macro_f1']:.4f}{note}")

    prod_pre = build_preprocessor(
        numeric_cols,
        categorical_cols,
        scaler=scaler,
        add_missing_indicator=add_missing_indicator,
    )
    prod_pipe = _candidate_pipelines(prod_pre, random_state)[chosen_name]
    prod_pipe = _calibrate_pipeline(prod_pipe, cv=3, method="isotonic")

    X_prod, y_prod = (X_tr, y_tr) if split_mask is not None else (X, y)
    fit_silenced(prod_pipe, X_prod, y_prod)

    try:
        proba = prod_pipe.predict_proba(X_te)
        pos_idx = list(prod_pipe[-1].classes_).index(1)
        _print_probability_histogram(proba[:, pos_idx])
    except Exception as exc:
        print(f"      [skip] calibration histogram: {exc}")

    tuning = tune_threshold(prod_pipe, X_te, y_te, min_recall=threshold_min_recall)
    print_threshold_summary(tuning)

    return {
        "pipeline": prod_pipe,
        "best_model": chosen_name,
        "macro_f1": chosen_metrics["macro_f1"],
        "weighted_f1": chosen_metrics["weighted_f1"],
        "roc_auc": chosen_metrics.get("roc_auc"),
        "pr_auc": chosen_metrics.get("pr_auc"),
        "report": chosen_metrics["report"],
        "thresholds": {
            "default": tuning.get("default"),
            "balanced": tuning.get("balanced"),
            "high_recall": tuning.get("high_recall"),
            "min_recall_target": tuning.get("min_recall_target"),
            "high_recall_feasible": tuning.get("high_recall_feasible"),
        },
        "preprocessor": prod_pre,
        "X_test": X_te,
        "y_test": y_te,
    }


def _train_attack(
    X: pd.DataFrame,
    y_atk_raw: np.ndarray,
    *,
    numeric_cols: List[str],
    categorical_cols: List[str],
    test_size: float,
    random_state: int,
    scaler: str,
    add_missing_indicator: bool,
    attack_min_samples: int,
    attack_top_n: Optional[int],
    split_mask: Optional[np.ndarray] = None,
) -> Optional[Dict[str, Any]]:
    y_collapsed, absorbed, coverage = _collapse_rare_classes(
        y_atk_raw,
        min_samples=attack_min_samples,
        top_n=attack_top_n,
    )
    classes = set(y_collapsed)
    if len(classes - {"benign", "unknown"}) < 2:
        print("      [skip] fewer than 2 attack classes -- not training attack model")
        return None

    print_class_distribution(y_collapsed, "Attack types (after merge)")
    print(f"      coverage_ratio={coverage:.2%}  absorbed={len(absorbed)}")

    if split_mask is not None:
        mask = np.asarray(split_mask, dtype=bool)
        X_tr = X.iloc[np.where(mask)[0]].reset_index(drop=True)
        X_te = X.iloc[np.where(~mask)[0]].reset_index(drop=True)
        y_tr = y_collapsed[mask]
        y_te = y_collapsed[~mask]
        if len(np.unique(y_tr)) < 2 or len(X_te) == 0:
            print("      [skip] native split has <2 classes in train or empty test")
            return None
    else:
        sss = StratifiedShuffleSplit(
            n_splits=1,
            test_size=test_size,
            random_state=random_state,
        )
        try:
            tr_idx, te_idx = next(sss.split(X, y_collapsed))
        except ValueError as exc:
            print(f"      [skip] stratified split failed -- {exc}")
            return None
        X_tr, X_te = X.iloc[tr_idx], X.iloc[te_idx]
        y_tr, y_te = y_collapsed[tr_idx], y_collapsed[te_idx]

    pre = build_preprocessor(
        numeric_cols,
        categorical_cols,
        scaler=scaler,
        add_missing_indicator=add_missing_indicator,
    )
    candidates = _candidate_pipelines(pre, random_state)
    best_name, best_metrics, best_pipe = None, None, None
    total_suppressed = 0
    for name, pipe in candidates.items():
        try:
            total_suppressed += fit_silenced(pipe, X_tr, y_tr)
            m = evaluate_model(pipe, X_te, y_te, name, is_binary=False)
            if best_metrics is None or m["macro_f1"] > best_metrics["macro_f1"]:
                best_name, best_metrics, best_pipe = name, m, pipe
        except Exception as exc:
            print(f"      {name}: FAILED -- {exc}")

    if best_pipe is None:
        return None

    note = (
        f"  (convergence warnings suppressed: {total_suppressed})"
        if total_suppressed
        else ""
    )
    print(
        f"      best_attack={best_name}  macro_f1={best_metrics['macro_f1']:.4f}{note}"
    )

    prod_pre = build_preprocessor(
        numeric_cols,
        categorical_cols,
        scaler=scaler,
        add_missing_indicator=add_missing_indicator,
    )
    prod_pipe = _candidate_pipelines(prod_pre, random_state)[best_name]
    X_prod, y_prod = (X_tr, y_tr) if split_mask is not None else (X, y_collapsed)
    fit_silenced(prod_pipe, X_prod, y_prod)
    return {
        "pipeline": prod_pipe,
        "best_model": best_name,
        "macro_f1": best_metrics["macro_f1"],
        "weighted_f1": best_metrics["weighted_f1"],
        "report": best_metrics["report"],
        "coverage_ratio": float(coverage),
        "absorbed_classes": list(absorbed.keys()),
        "kept_classes": sorted(classes),
    }


def train_specialist(
    source_name: str,
    dataset: LoadedDataset,
    *,
    model_dir: str | Path,
    test_size: float = 0.3,
    random_state: int = 42,
    scaler: str = "robust",
    add_missing_indicator: bool = True,
    attack_min_samples: int = 200,
    attack_top_n: Optional[int] = None,
    threshold_min_recall: float = 0.80,
    skip_attack: bool = False,
) -> Optional[SpecialistModel]:
    print(f"\n  Training specialist: {source_name}")
    sliced = _select_source_rows(dataset, source_name)
    if sliced is None or sliced["n"] == 0:
        print(f"    [skip] no rows for source '{source_name}'")
        return None

    X = sliced["X"]
    y_bin = sliced["y_bin"]
    y_atk = sliced["y_atk"]
    num_c = sliced["numeric_columns"]
    cat_c = sliced["categorical_columns"]
    split_mask_src = sliced.get("split_mask")
    print(
        f"    rows={sliced['n']:,}  "
        f"benign={int((y_bin == 0).sum()):,}  "
        f"malicious={int((y_bin == 1).sum()):,}  "
        f"features={len(num_c) + len(cat_c)}  "
        f"dropped_cols={len(sliced['dropped_columns'])}"
    )

    try:
        binary = _train_binary(
            X,
            y_bin,
            numeric_cols=num_c,
            categorical_cols=cat_c,
            test_size=test_size,
            random_state=random_state,
            scaler=scaler,
            add_missing_indicator=add_missing_indicator,
            threshold_min_recall=threshold_min_recall,
            split_mask=split_mask_src,
        )
    except Exception as exc:
        print(f"    [skip] binary training failed -- {exc}")
        return None

    attack: Optional[Dict[str, Any]] = None
    if not skip_attack:
        mal_mask = y_bin == 1
        if int(mal_mask.sum()) >= 50:
            print(
                f"    Attack-type training on {int(mal_mask.sum()):,} malicious rows ..."
            )
            try:
                attack = _train_attack(
                    X.loc[mal_mask].reset_index(drop=True),
                    y_atk[mal_mask],
                    numeric_cols=num_c,
                    categorical_cols=cat_c,
                    test_size=test_size,
                    random_state=random_state,
                    scaler=scaler,
                    add_missing_indicator=add_missing_indicator,
                    attack_min_samples=attack_min_samples,
                    attack_top_n=attack_top_n,
                    split_mask=(
                        split_mask_src[mal_mask] if split_mask_src is not None else None
                    ),
                )
            except Exception as exc:
                print(f"    [skip] attack training failed -- {exc}")
                attack = None
        else:
            print(
                f"    [skip] attack training -- only {int(mal_mask.sum())} malicious rows"
            )

    schema = FeatureSchema.build(
        source_name,
        numeric_columns=num_c,
        categorical_columns=cat_c,
        sample_count=sliced["n"],
    )

    metrics: Dict[str, Any] = {
        "source": source_name,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "rows": sliced["n"],
        "binary": {
            "best_model": binary["best_model"],
            "macro_f1": binary["macro_f1"],
            "weighted_f1": binary["weighted_f1"],
            "roc_auc": binary["roc_auc"],
            "pr_auc": binary["pr_auc"],
            "report": binary["report"],
        },
        "thresholds": binary["thresholds"],
        "dropped_columns": [
            {"column": c, "reason": r} for c, r in sliced["dropped_columns"]
        ],
        "attack": (
            {
                "best_model": attack["best_model"],
                "macro_f1": attack["macro_f1"],
                "weighted_f1": attack["weighted_f1"],
                "report": attack["report"],
                "coverage_ratio": attack["coverage_ratio"],
                "absorbed_classes": attack["absorbed_classes"],
                "kept_classes": attack["kept_classes"],
            }
            if attack
            else None
        ),
    }

    specialist = SpecialistModel(
        name=source_name,
        binary_pipeline=binary["pipeline"],
        attack_pipeline=attack["pipeline"] if attack else None,
        preprocessor=binary["preprocessor"],
        schema=schema,
        metrics=metrics,
    )
    specialist.save(model_dir)
    return specialist


def _manifest_entry(specialist: SpecialistModel) -> Dict[str, Any]:
    name = specialist.name
    entry: Dict[str, Any] = {
        "name": name,
        "binary_path": f"{name}_binary.joblib",
        "schema_path": f"{name}_schema.json",
        "metrics_path": f"{name}_metrics.json",
    }
    if specialist.attack_pipeline is not None:
        entry["attack_path"] = f"{name}_attack.joblib"
    if specialist.preprocessor is not None:
        entry["preprocessor_path"] = f"{name}_preprocessor.joblib"
    bin_metrics = (specialist.metrics or {}).get("binary") or {}
    atk_metrics = (specialist.metrics or {}).get("attack") or {}
    entry["binary_macro_f1"] = bin_metrics.get("macro_f1")
    entry["attack_macro_f1"] = atk_metrics.get("macro_f1") if atk_metrics else None
    entry["expected_columns_count"] = len(specialist.schema.expected_columns)
    return entry


def train_all_specialists(
    dataset: LoadedDataset,
    *,
    model_dir: str | Path,
    sources: Optional[Iterable[str]] = None,
    test_size: float = 0.3,
    random_state: int = 42,
    scaler: str = "robust",
    add_missing_indicator: bool = True,
    attack_min_samples: int = 200,
    attack_top_n: Optional[int] = None,
    threshold_min_recall: float = 0.80,
    skip_attack: bool = False,
    min_route_confidence: float = 0.5,
) -> Dict[str, SpecialistModel]:
    if sources is None:
        sources = sorted({str(s) for s in np.unique(dataset.source_names)})
    model_dir = Path(model_dir)
    specialists: Dict[str, SpecialistModel] = {}
    for src in sources:
        spec = train_specialist(
            src,
            dataset,
            model_dir=model_dir,
            test_size=test_size,
            random_state=random_state,
            scaler=scaler,
            add_missing_indicator=add_missing_indicator,
            attack_min_samples=attack_min_samples,
            attack_top_n=attack_top_n,
            threshold_min_recall=threshold_min_recall,
            skip_attack=skip_attack,
        )
        if spec is not None:
            specialists[spec.name] = spec

    manifest = {
        "specialists": [_manifest_entry(s) for s in specialists.values()],
        "min_route_confidence": float(min_route_confidence),
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    (model_dir / "router_manifest.json").write_text(
        json.dumps(manifest, indent=2, default=str),
        encoding="utf-8",
    )
    print(
        f"\n  Wrote {model_dir / 'router_manifest.json'} with "
        f"{len(specialists)} specialist(s)."
    )
    return specialists
