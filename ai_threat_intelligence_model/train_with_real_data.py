from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    f1_score,
    precision_recall_fscore_support,
    roc_auc_score,
)

ROOT_DIR = Path(__file__).resolve().parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


_PLACEHOLDER_MARKERS = ("your_", "changeme", "xxxxxxxx")


def _looks_like_placeholder(value: str) -> bool:
    v = (value or "").strip().strip('"').strip("'").lower()
    if not v:
        return True
    return any(m in v for m in _PLACEHOLDER_MARKERS)


_env_file = ROOT_DIR / ".env"
if _env_file.exists():
    with _env_file.open("r", encoding="utf-8") as _f:
        for _line in _f:
            _line = _line.strip()
            if _line and not _line.startswith("#") and "=" in _line:
                _key, _, _val = _line.partition("=")
                _key = _key.strip()
                _val = _val.strip().strip('"').strip("'")
                if not _key:
                    continue
                _existing = os.environ.get(_key)
                if _existing is None or _looks_like_placeholder(_existing):
                    os.environ[_key] = _val

from threat_intel.analyst_pipeline import RouterAnalystPipeline
from threat_intel.data_loader import (
    FlowDatasetLoader,
    LoadedDataset,
    audit_features,
    print_audit,
)
from threat_intel.ioc_enrichment import OTXProvider
from threat_intel.router import Router
from threat_intel.training.specialist_trainer import train_all_specialists
from threat_intel.training_pipeline import (
    OLD_PIPELINE_AUDIT,
    ThreatClassifier,
    _collapse_rare_classes,
    build_preprocessor,
    print_class_distribution,
    tune_threshold,
    print_threshold_summary,
)


def _print_otx_status() -> None:
    from threat_intel.ioc_enrichment import _is_valid_otx_key

    provider = OTXProvider()
    key = provider.api_key or ""
    if not key:
        print("  OTX_API_KEY:   <not set -- OTXProvider will return mock data>")
        return

    env_val = os.environ.get("OTX_API_KEY") or ""
    if _is_valid_otx_key(env_val) and env_val.strip('"').strip("'") == key:
        source = "env / .env"
    elif env_val and not _is_valid_otx_key(env_val):
        source = (
            f"hardcoded fallback (rejected env value '{env_val[:12]}...' "
            "as placeholder/invalid)"
        )
    else:
        source = "hardcoded fallback (ioc_enrichment.py)"

    masked = f"{key[:8]}...{key[-4:]}" if len(key) >= 16 else "***"
    print(f"  OTX_API_KEY:   {masked}  (len={len(key)}, source={source})")
    try:
        import requests

        resp = requests.get(
            "https://otx.alienvault.com/api/v1/user/me",
            headers={"X-OTX-API-KEY": key, "Accept": "application/json"},
            timeout=10,
        )
        if resp.status_code == 200:
            username = resp.json().get("username", "unknown")
            print(f"  OTX live probe: OK (authenticated as '{username}')")
        elif resp.status_code in (401, 403):
            print(
                f"  OTX live probe: AUTH FAILED (HTTP {resp.status_code}) "
                "-- check the key."
            )
        else:
            print(f"  OTX live probe: HTTP {resp.status_code}")
    except Exception as exc:
        print(f"  OTX live probe: skipped ({exc.__class__.__name__})")


def _evaluate_on_test(
    pipeline: "Pipeline",
    X_test: pd.DataFrame,
    y_test: np.ndarray,
    *,
    threshold: Optional[float] = None,
    threshold_mode: str = "default",
) -> Dict[str, Any]:
    try:
        proba = pipeline.predict_proba(X_test)
        classes = list(pipeline[-1].classes_)
        pos_idx = classes.index(1)
        scores = proba[:, pos_idx]
    except Exception:
        scores = None

    if threshold is not None and scores is not None:
        y_pred = (scores >= float(threshold)).astype(int)
        applied_threshold = float(threshold)
        applied_mode = threshold_mode
    else:
        y_pred = pipeline.predict(X_test)
        applied_threshold = 0.5
        applied_mode = "default"

    acc = float(accuracy_score(y_test, y_pred))
    prec, rec, f1, _ = precision_recall_fscore_support(
        y_test,
        y_pred,
        labels=[1],
        zero_division=0,
    )
    macro_f1 = float(f1_score(y_test, y_pred, average="macro", zero_division=0))
    weighted_f1 = float(f1_score(y_test, y_pred, average="weighted", zero_division=0))
    roc_auc = None
    if scores is not None:
        try:
            roc_auc = float(roc_auc_score(y_test, scores))
        except Exception:
            roc_auc = None

    return {
        "accuracy": acc,
        "malicious_precision": float(prec[0]),
        "malicious_recall": float(rec[0]),
        "malicious_f1": float(f1[0]),
        "macro_f1": macro_f1,
        "weighted_f1": weighted_f1,
        "roc_auc": roc_auc,
        "threshold": applied_threshold,
        "threshold_mode": applied_mode,
        "report": classification_report(y_test, y_pred, zero_division=0),
    }


def _print_test_metrics(metrics: Dict[str, Any], *, heading: str) -> None:
    print(f"\n  {heading}")
    print(
        f"    threshold           : {metrics.get('threshold', 0.5):.4f} "
        f"({metrics.get('threshold_mode', 'default')})"
    )
    print(f"    accuracy            : {metrics['accuracy']:.4f}")
    print(f"    precision (malicious): {metrics['malicious_precision']:.4f}")
    print(f"    recall    (malicious): {metrics['malicious_recall']:.4f}")
    print(f"    f1        (malicious): {metrics['malicious_f1']:.4f}")
    print(f"    macro_f1            : {metrics['macro_f1']:.4f}")
    print(f"    weighted_f1         : {metrics['weighted_f1']:.4f}")
    if metrics.get("roc_auc") is not None:
        print(f"    roc_auc             : {metrics['roc_auc']:.4f}")
    print("\n  Classification report:")
    for line in metrics["report"].splitlines():
        print(f"    {line}")


def main() -> None:
    ap = argparse.ArgumentParser(
        description=(
            "Train the threat-intel system on the UNSW-NB15 train/test split. "
            "The router / enrichment / explanation / scoring layers are "
            "unchanged -- this script only updates dataset loading, the "
            "training pipeline, and feature selection."
        )
    )
    ap.add_argument(
        "--datasets-dir",
        required=True,
        help="Directory containing UNSW_NB15_training-set.csv and "
        "UNSW_NB15_testing-set.csv.",
    )
    ap.add_argument("--model-dir", default="models")
    ap.add_argument(
        "--max-samples",
        type=int,
        default=None,
        help="Optional cap per split for fast smoke tests.",
    )
    ap.add_argument("--random-state", type=int, default=42)
    ap.add_argument(
        "--binary-only", action="store_true", help="Skip the attack-type classifier."
    )
    ap.add_argument(
        "--attack-min-samples",
        type=int,
        default=200,
        help="Collapse attack classes below this count to 'other'.",
    )
    ap.add_argument(
        "--attack-top-n",
        type=int,
        default=None,
        help="Keep only the top-N attack classes; overrides --attack-min-samples.",
    )
    ap.add_argument(
        "--threshold-recall",
        type=float,
        default=0.80,
        help="Target malicious recall for the high-recall threshold.",
    )
    ap.add_argument(
        "--skip-specialists",
        action="store_true",
        help="Skip per-source specialist training (router will be empty).",
    )
    ap.add_argument(
        "--specialist-model-dir",
        default=None,
        help="Where per-source specialist artefacts are written.  "
        "Defaults to --model-dir.",
    )
    ap.add_argument(
        "--router-min-confidence",
        type=float,
        default=0.5,
        help="Router falls back to UNKNOWN below this schema-match score.",
    )
    ap.add_argument(
        "--demo-benign",
        type=int,
        default=2,
        help="Benign rows in the balanced demo (Section J).",
    )
    ap.add_argument(
        "--demo-malicious",
        type=int,
        default=3,
        help="Malicious rows in the balanced demo (Section J).",
    )
    ap.add_argument(
        "--allow-private-ip-enrichment",
        action="store_true",
        help="Allow OTX lookups on RFC1918/loopback/CGNAT IPs.",
    )
    ap.add_argument(
        "--debug-otx",
        action="store_true",
        help="Print one [otx] line per enrichment call.",
    )
    ap.add_argument(
        "--multi-specialist-compare",
        action="store_true",
        help="Enable Router Stage 4 (second-opinion between top-2 specialists).",
    )
    ap.add_argument(
        "--ambiguity-margin",
        type=float,
        default=0.15,
        help="Router margin below which schema scores are treated as ambiguous.",
    )
    args = ap.parse_args()

    datasets_path = Path(args.datasets_dir)
    if not datasets_path.exists():
        print(f"Error: datasets directory not found: {datasets_path}")
        sys.exit(1)

    model_dir = Path(args.model_dir)
    model_dir.mkdir(parents=True, exist_ok=True)

    print("=" * 70)
    print("STEP 0  Threat-intel provider status")
    print("=" * 70)
    _print_otx_status()
    print("  Used by:        RouterAnalystPipeline / IntelAssistantPipeline")

    print("\n" + "=" * 70)
    print("STEP 1  Audit of old pipeline (label-leakage review)")
    print("=" * 70)
    print(OLD_PIPELINE_AUDIT)

    print("\n" + "=" * 70)
    print("STEP 2  Loading UNSW-NB15 (native train / test split)")
    print("=" * 70)
    loader = FlowDatasetLoader(
        max_samples_per_dataset=args.max_samples,
        random_state=args.random_state,
    )
    train_ds, test_ds = loader.load_unsw_nb15_split(datasets_path)
    ds = loader.load_all(datasets_path)

    train_mask = ds.split_mask.astype(bool)
    test_mask = ~train_mask
    X_train = ds.X[train_mask].reset_index(drop=True)
    X_test = ds.X[test_mask].reset_index(drop=True)
    y_train = ds.y_binary[train_mask]
    y_test = ds.y_binary[test_mask]

    print(f"\n  Dataset shape:")
    print(f"    train: X={X_train.shape}  y={y_train.shape}")
    print(f"    test : X={X_test.shape}  y={y_test.shape}")
    print(f"    numeric features: {len(ds.numeric_columns)}")
    print(f"    sources:          {sorted(set(ds.source_names))}")

    print_class_distribution(y_train, "Binary (train)")
    print_class_distribution(y_test, "Binary (test)")
    print_class_distribution(ds.y_attack_type[train_mask], "Attack types (train)")
    print_class_distribution(ds.y_attack_type[test_mask], "Attack types (test)")

    print("\n" + "=" * 70)
    print("STEP 3  Feature audit (constants, NaN rates, leakage check)")
    print("=" * 70)
    aud = audit_features(ds.X, ds.y_binary, ds.numeric_columns)
    print_audit(aud)
    if aud["high_corr"]:
        print(
            "\n  LEAKAGE GATE FAILED: features above have |r| > 0.85 to the "
            "binary label.  Review data_loader.py feature selection before "
            "re-running."
        )
        sys.exit(2)

    print("\n" + "=" * 70)
    print("STEP 4  Train classifier (StandardScaler, native train/test split)")
    print("=" * 70)

    tc = ThreatClassifier(model_dir=str(model_dir), random_state=args.random_state)
    tc.train(
        ds,
        holdout_source="",
        skip_attack_type=args.binary_only,
        scaler="standard",
    )

    default_test_metrics = _evaluate_on_test(tc.binary_pipeline, X_test, y_test)
    _print_test_metrics(
        default_test_metrics,
        heading="Evaluation on held-out UNSW-NB15 test split (default=0.5)",
    )

    from sklearn.model_selection import StratifiedShuffleSplit

    sss = StratifiedShuffleSplit(
        n_splits=1,
        test_size=0.2,
        random_state=args.random_state,
    )
    _, val_idx = next(sss.split(X_train, y_train))
    X_val = X_train.iloc[val_idx].reset_index(drop=True)
    y_val = y_train[val_idx]
    tuning = tune_threshold(
        tc.binary_pipeline,
        X_val,
        y_val,
        min_recall=args.threshold_recall,
    )
    print_threshold_summary(tuning)

    balanced = tuning.get("balanced") or {}
    balanced_thr = balanced.get("threshold")
    balanced_thr = float(balanced_thr) if balanced_thr is not None else 0.5
    test_metrics = _evaluate_on_test(
        tc.binary_pipeline,
        X_test,
        y_test,
        threshold=balanced_thr,
        threshold_mode="balanced",
    )
    _print_test_metrics(
        test_metrics,
        heading=(
            f"Evaluation on held-out UNSW-NB15 test split "
            f"(balanced={balanced_thr:.4f}, NEW DEFAULT)"
        ),
    )

    bin_meta_path = model_dir / "binary_classifier.metadata.json"
    bin_meta: Dict[str, Any] = {}
    if bin_meta_path.exists():
        try:
            bin_meta = json.loads(bin_meta_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            bin_meta = {}
    bin_meta["thresholds"] = {
        "default": tuning.get("default"),
        "balanced": tuning.get("balanced"),
        "high_recall": tuning.get("high_recall"),
        "min_recall_target": tuning.get("min_recall_target"),
        "high_recall_feasible": tuning.get("high_recall_feasible"),
    }
    bin_meta["default_operating_mode"] = "balanced"
    bin_meta["test_set_metrics"] = test_metrics
    bin_meta["test_set_metrics_at_0.5"] = default_test_metrics
    bin_meta_path.write_text(
        json.dumps(bin_meta, indent=2, default=str), encoding="utf-8"
    )

    prod_pre = build_preprocessor(
        ds.numeric_columns,
        [],
        scaler="standard",
        add_missing_indicator=True,
    )
    try:
        prod_pre.fit(X_train)
        joblib.dump(prod_pre, model_dir / "preprocessor.joblib")
    except Exception as exc:
        print(f"  [warn] preprocessor.joblib not saved: {exc}")

    print("\n" + "=" * 70)
    print("STEP 5  Attack-type coverage summary")
    print("=" * 70)
    mal_mask = ds.y_binary == 1
    atk_raw = ds.y_attack_type[mal_mask]
    atk_collapsed, absorbed, coverage = _collapse_rare_classes(
        atk_raw,
        min_samples=args.attack_min_samples,
        top_n=args.attack_top_n,
    )
    mode_label = (
        f"top_n={args.attack_top_n}"
        if args.attack_top_n
        else f"min_samples={args.attack_min_samples}"
    )
    print(f"  Mode:            {mode_label}")
    print(f"  Raw classes:     {len(set(atk_raw))}")
    print(f"  Kept classes:    {len(set(atk_collapsed))}")
    print(f"  Coverage ratio:  {coverage:.2%}")
    if absorbed:
        print(f"  Absorbed into 'other': {len(absorbed)} classes")

    print("\n" + "=" * 70)
    print("STEP 6  Specialist training (router dispatch target)")
    print("=" * 70)
    specialist_model_dir = Path(args.specialist_model_dir or args.model_dir)
    unique_sources = sorted({str(s) for s in np.unique(ds.source_names)})
    specialists: Dict[str, Any] = {}
    if args.skip_specialists:
        print("  [skip] --skip-specialists -- no specialists trained")
    else:
        specialists = train_all_specialists(
            ds,
            model_dir=specialist_model_dir,
            sources=unique_sources,
            test_size=0.3,
            random_state=args.random_state,
            scaler="standard",
            add_missing_indicator=True,
            attack_min_samples=args.attack_min_samples,
            attack_top_n=args.attack_top_n,
            threshold_min_recall=args.threshold_recall,
            min_route_confidence=args.router_min_confidence,
        )

    specialist_summary = []
    for name, spec in specialists.items():
        bin_metrics = (spec.metrics or {}).get("binary") or {}
        atk_metrics = (spec.metrics or {}).get("attack") or {}
        specialist_summary.append(
            {
                "source": name,
                "rows": (spec.metrics or {}).get("rows"),
                "binary_best_model": bin_metrics.get("best_model"),
                "binary_macro_f1": bin_metrics.get("macro_f1"),
                "attack_best_model": (
                    atk_metrics.get("best_model") if atk_metrics else None
                ),
                "attack_macro_f1": atk_metrics.get("macro_f1") if atk_metrics else None,
                "attack_coverage_ratio": (
                    atk_metrics.get("coverage_ratio") if atk_metrics else None
                ),
                "thresholds": (spec.metrics or {}).get("thresholds"),
                "expected_columns_count": len(spec.schema.expected_columns),
            }
        )

    print("\n" + "=" * 70)
    print("STEP 7  Router evaluation")
    print("=" * 70)
    router_eval: Dict[str, Any] = {
        "explicit": None,
        "inferred": None,
        "delta": None,
        "specialists": list(specialists.keys()),
    }
    if not specialists:
        print("  [skip] no specialists registered -- nothing to route")
    else:
        router = Router(
            specialists.values(),
            min_route_confidence=args.router_min_confidence,
        )
        max_eval = min(len(ds.X), 3_000)
        rng_state = np.random.RandomState(args.random_state)
        eval_idx = rng_state.choice(len(ds.X), size=max_eval, replace=False)
        eval_idx.sort()
        eval_records = ds.X.iloc[eval_idx].to_dict(orient="records")
        eval_sources = ds.source_names[eval_idx]

        correct = 0
        explicit_unknown = 0
        for rec, src in zip(eval_records, eval_sources):
            decision = router.route(rec, explicit_source=str(src))
            if decision.source_model == str(src):
                correct += 1
            elif decision.source_model == "none":
                explicit_unknown += 1
        explicit_acc = correct / max(len(eval_records), 1)
        print(
            f"  Explicit-source routing accuracy: {explicit_acc:.4f} "
            f"({correct}/{len(eval_records)} correct, {explicit_unknown} unknown)"
        )

        inferred_correct = 0
        low_confidence = 0
        fallback_count = 0
        confusion: Dict[str, Counter] = {
            s: Counter() for s in router.known_sources + ["none"]
        }
        for rec, src in zip(eval_records, eval_sources):
            stripped = {
                k: v
                for k, v in rec.items()
                if k not in ("source", "source_name", "source_dataset", "_source")
            }
            decision = router.route(stripped)
            confusion.setdefault(str(src), Counter())[decision.source_model] += 1
            if decision.source_model == "none":
                fallback_count += 1
            else:
                if decision.routing_confidence < args.router_min_confidence + 0.10:
                    low_confidence += 1
                if decision.source_model == str(src):
                    inferred_correct += 1
        inferred_acc = inferred_correct / max(len(eval_records), 1)
        print(
            f"  Inferred routing accuracy:        {inferred_acc:.4f} "
            f"({inferred_correct}/{len(eval_records)} correct)"
        )
        print(f"  Low-confidence routings:          {low_confidence}")
        print(f"  Fallback (UNKNOWN) routings:      {fallback_count}")

        router_eval = {
            "explicit_accuracy": explicit_acc,
            "inferred_accuracy": inferred_acc,
            "delta": explicit_acc - inferred_acc,
            "low_confidence_count": low_confidence,
            "fallback_count": fallback_count,
            "evaluated_rows": len(eval_records),
            "specialists": list(router.known_sources),
            "confusion_matrix": {
                true_src: dict(c) for true_src, c in confusion.items()
            },
        }

    print("\n" + "=" * 70)
    print("STEP 8  Final summary")
    print("=" * 70)

    summary = {
        "config": {
            "datasets_dir": str(datasets_path),
            "model_dir": str(model_dir),
            "scaler": "standard",
            "max_samples": args.max_samples,
            "attack_min_samples": args.attack_min_samples,
            "attack_top_n": args.attack_top_n,
            "threshold_recall": args.threshold_recall,
        },
        "dataset_shape": {
            "train": {"rows": int(len(X_train)), "features": int(X_train.shape[1])},
            "test": {"rows": int(len(X_test)), "features": int(X_test.shape[1])},
            "sources": unique_sources,
        },
        "binary": {
            "best_model": (tc.metadata or {}).get("binary_best_model"),
            "macro_f1": (tc.metadata or {}).get("binary_macro_f1"),
            "test_set_metrics": test_metrics,
            "thresholds": bin_meta.get("thresholds"),
        },
        "attack_type_setup": {
            "mode": mode_label,
            "coverage_ratio": coverage,
            "kept_classes": int(len(set(atk_collapsed))),
            "absorbed_classes": list(absorbed.keys()),
        },
        "specialists_trained": specialist_summary,
        "router_evaluation": router_eval,
    }
    summary_path = model_dir / "summary_report.json"
    summary_path.write_text(
        json.dumps(summary, indent=2, default=str), encoding="utf-8"
    )

    print(f"\n  1. Dataset shape:")
    print(f"     train = {len(X_train):,} rows x {X_train.shape[1]} features")
    print(f"     test  = {len(X_test):,} rows x {X_test.shape[1]} features")
    print(f"\n  2. Best binary model (global):")
    print(
        f"     {summary['binary']['best_model']}  "
        f"macro_f1={summary['binary']['macro_f1']}"
    )
    print(
        f"\n  3. Test-set metrics at BALANCED threshold "
        f"(threshold={test_metrics['threshold']:.4f}, "
        f"mode={test_metrics['threshold_mode']}):"
    )
    print(f"     accuracy            = {test_metrics['accuracy']:.4f}")
    print(f"     malicious precision = {test_metrics['malicious_precision']:.4f}")
    print(f"     malicious recall    = {test_metrics['malicious_recall']:.4f}")
    print(f"     malicious f1        = {test_metrics['malicious_f1']:.4f}")
    print(f"     macro_f1            = {test_metrics['macro_f1']:.4f}")
    print(f"     weighted_f1         = {test_metrics['weighted_f1']:.4f}")
    print(
        f"     (reference @ default=0.5: acc={default_test_metrics['accuracy']:.4f}, "
        f"f1={default_test_metrics['malicious_f1']:.4f}, "
        f"macro_f1={default_test_metrics['macro_f1']:.4f})"
    )
    if test_metrics.get("roc_auc") is not None:
        print(f"     roc_auc             = {test_metrics['roc_auc']:.4f}")

    print("\n  4. Specialists trained:")
    if not specialist_summary:
        print("     -- none (Step 6 disabled or all sources failed)")
    for s in specialist_summary:
        atk = (
            f"  attack={s['attack_best_model']} (macro_f1={s['attack_macro_f1']:.4f})"
            if s["attack_best_model"]
            else "  attack=n/a"
        )
        print(
            f"     [{s['source']:<12s}] rows={s['rows']:,}  "
            f"binary={s['binary_best_model']} (macro_f1={s['binary_macro_f1']:.4f}){atk}"
        )

    print("\n  5. Router evaluation:")
    if router_eval and router_eval.get("evaluated_rows"):
        print(
            f"     explicit_accuracy={router_eval['explicit_accuracy']:.4f}  "
            f"inferred_accuracy={router_eval['inferred_accuracy']:.4f}  "
            f"delta={router_eval['delta']:+.4f}"
        )
        print(
            f"     low_confidence_routings={router_eval['low_confidence_count']}  "
            f"fallback_routings={router_eval['fallback_count']}  "
            f"evaluated_rows={router_eval['evaluated_rows']}"
        )
    else:
        print("     -- no specialists registered")

    print(f"\n  Wrote {summary_path}")

    print("\n" + "=" * 70)
    print("STEP 9  Balanced demo (Router + Specialists + OTX fusion)")
    print("=" * 70)
    section_j_rows: List[Dict[str, Any]] = []
    if not specialists:
        print("  [skip] no specialists registered -- balanced demo not available")
    else:
        try:
            demo_records, demo_sources, demo_labels = _balanced_sample(
                ds.X,
                ds.y_binary,
                ds.source_names,
                n_benign=args.demo_benign,
                n_malicious=args.demo_malicious,
                random_state=args.random_state,
            )
            probes = _build_public_ip_probes(demo_records, demo_sources)
            demo_records = list(demo_records) + [p[0] for p in probes]
            demo_sources = list(demo_sources) + [p[1] for p in probes]
            demo_labels = list(demo_labels) + [p[2] for p in probes]

            pipeline = RouterAnalystPipeline(
                model_dir=str(specialist_model_dir),
                min_route_confidence=args.router_min_confidence,
                ambiguity_margin=args.ambiguity_margin,
                allow_private_ip_enrichment=args.allow_private_ip_enrichment,
                multi_specialist_compare=args.multi_specialist_compare,
                debug_otx=args.debug_otx,
            )
            for i, (rec, src, label) in enumerate(
                zip(demo_records, demo_sources, demo_labels)
            ):
                stripped = {
                    k: v
                    for k, v in rec.items()
                    if k not in ("source", "source_name", "source_dataset", "_source")
                }
                pred = pipeline.analyze(stripped, explanation_mode="elite")
                tag = "MALICIOUS" if int(label) == 1 else "BENIGN"
                is_probe = isinstance(src, str) and src.startswith("probe:")
                banner = f"row {i}  (true={tag}"
                if is_probe:
                    banner += f", probe={src.split(':', 1)[1]}"
                else:
                    banner += f", true_source={src}"
                banner += ")"
                print(f"\n  {banner}:")
                print(
                    f"    routing.stage:        {pred.routing_stage}  "
                    f"(fallback={pred.routing_fallback_used})"
                )
                print(f"    routed_to:            {pred.source_model}")
                print(
                    f"    routing_confidence:   {pred.routing_confidence:.2%}  "
                    f"(margin={pred.routing_margin:+.2%})"
                )
                print(f"    verdict:              {pred.verdict}")
                print(
                    f"    probability/threshold: {pred.malicious_probability:.2f}"
                    f" / {pred.threshold_used:.2f} ({pred.threshold_mode})"
                )
                print(
                    f"    confidence_level:     {pred.confidence_level}  "
                    f"(distance={pred.distance_from_threshold:.2f})"
                )
                print(
                    f"    attack_type:          {pred.attack_type or 'n/a'}"
                    + (
                        f" (conf={pred.attack_type_confidence:.2f})"
                        if pred.attack_type_confidence is not None
                        else ""
                    )
                )
                print(
                    f"    risk_level:           {pred.risk_level}  "
                    f"(score={pred.risk_score}/100)"
                )
                print(f"    recommended_action:   {pred.recommended_action}")
                otx = pred.enrichment or {}
                if otx.get("queried"):
                    pulse = otx.get("pulse_count")
                    indicator = otx.get("indicator")
                    print(
                        f"    enrichment:           queried=True  "
                        f"source={otx.get('source', 'mock')}  "
                        f"indicator={indicator}  "
                        f"reputation={otx.get('reputation', 'unknown')}"
                        + (f"  pulses={pulse}" if pulse is not None else "")
                    )
                else:
                    print(
                        f"    enrichment:           queried=False  "
                        f"skip_reason={otx.get('skip_reason', 'n/a')}"
                    )
                print(f"    agreement:            {pred.agreement_label}")
                print(
                    f"    evidence_basis:       {pred.evidence_basis}  "
                    f"uncertainty={pred.uncertainty_level}"
                )
                print(f"\n    explanation:")
                print(f"      {pred.explanation}")

                if i == 0:
                    print("\n    GROUPED OUTPUT (row 0, for schema review):")
                    print(
                        "\n".join(
                            "      " + line
                            for line in json.dumps(
                                pred.to_dict(), indent=2, default=str
                            ).splitlines()
                        )
                    )

                section_j_rows.append(
                    {
                        "row": i,
                        "true_label": tag,
                        "true_source": src,
                        "is_probe": is_probe,
                        "routed_to": pred.source_model,
                        "stage": pred.routing_stage,
                        "routing_confidence": round(pred.routing_confidence, 4),
                        "fallback_used": bool(pred.routing_fallback_used),
                        "verdict": pred.verdict,
                        "malicious_probability": round(pred.malicious_probability, 4),
                        "risk_level": pred.risk_level,
                        "recommended_action": pred.recommended_action,
                        "enrichment_queried": bool(otx.get("queried")),
                        "enrichment_skip_reason": otx.get("skip_reason"),
                        "enrichment_source": otx.get("source"),
                        "otx_reputation": otx.get("reputation"),
                        "pulse_count": otx.get("pulse_count"),
                        "evidence_basis": pred.evidence_basis,
                        "uncertainty_level": pred.uncertainty_level,
                        "elite_explanation": pred.explanation,
                    }
                )

            no_ioc_pred = pipeline.analyze(
                {"Dst Port": 80, "Protocol": 6},
                explanation_mode="elite",
            )
            print("\n  no-IOC sanity probe:")
            print(f"    routed_to:          {no_ioc_pred.source_model}")
            print(f"    routing.stage:      {no_ioc_pred.routing_stage}")
            print(
                f"    enrichment.queried: " f"{no_ioc_pred.enrichment.get('queried')}"
            )
            print(f"    explanation:        {no_ioc_pred.explanation}")
            section_j_rows.append(
                {
                    "row": "no_ioc_probe",
                    "routed_to": no_ioc_pred.source_model,
                    "stage": no_ioc_pred.routing_stage,
                    "enrichment_queried": False,
                    "enrichment_skip_reason": (no_ioc_pred.enrichment or {}).get(
                        "skip_reason"
                    ),
                    "enrichment_source": (no_ioc_pred.enrichment or {}).get("source"),
                    "verdict": no_ioc_pred.verdict,
                    "recommended_action": no_ioc_pred.recommended_action,
                    "evidence_basis": no_ioc_pred.evidence_basis,
                    "uncertainty_level": no_ioc_pred.uncertainty_level,
                    "elite_explanation": no_ioc_pred.explanation,
                    "is_probe": True,
                }
            )
        except Exception as exc:
            print(f"  [skip] balanced demo failed -- {exc.__class__.__name__}: {exc}")

    print("\n" + "=" * 70)
    print("STEP 10 OTX + routing verification report")
    print("=" * 70)
    otx_report = _build_otx_verification_report(
        section_j_rows,
        specialists=specialists,
        router_min_confidence=args.router_min_confidence,
        ambiguity_margin=args.ambiguity_margin,
    )
    _print_otx_report(otx_report)
    otx_report_path = model_dir / "otx_verification_report.json"
    otx_report_path.write_text(
        json.dumps(otx_report, indent=2, default=str), encoding="utf-8"
    )
    print(f"\n  Wrote {otx_report_path}")

    print("\n" + "=" * 70)
    print("STEP 11 Stability summary")
    print("=" * 70)
    stability = _build_stability_summary(
        specialists=specialists,
        router_eval=router_eval,
        otx_report=otx_report,
    )
    _print_stability_summary(stability)
    stability_path = model_dir / "stability_report.json"
    stability_path.write_text(
        json.dumps(stability, indent=2, default=str), encoding="utf-8"
    )
    print(f"\n  Wrote {stability_path}")

    print("\n" + "=" * 70)
    print("STEP 12 Operating-mode summary (default threshold = balanced)")
    print("=" * 70)

    print("\n  1. Active default threshold / mode")
    for s in specialist_summary:
        thresholds = s.get("thresholds") or {}
        balanced_block = thresholds.get("balanced") or {}
        balanced_thr_val = balanced_block.get("threshold")
        mode = "balanced" if balanced_thr_val is not None else "default"
        thr_display = (
            f"{float(balanced_thr_val):.4f}"
            if balanced_thr_val is not None
            else "0.5000"
        )
        print(
            f"     specialist={s['source']:<12s} mode={mode:<8s} "
            f"threshold={thr_display}"
        )
    print(
        f"     global classifier   mode={test_metrics['threshold_mode']:<8s} "
        f"threshold={test_metrics['threshold']:.4f}"
    )

    print("\n  2. Updated test metrics at the new default threshold:")
    print(f"     accuracy            = {test_metrics['accuracy']:.4f}")
    print(f"     malicious precision = {test_metrics['malicious_precision']:.4f}")
    print(f"     malicious recall    = {test_metrics['malicious_recall']:.4f}")
    print(f"     malicious f1        = {test_metrics['malicious_f1']:.4f}")
    print(f"     macro_f1            = {test_metrics['macro_f1']:.4f}")

    print("\n  3. Sample analyst outputs (after wording cleanup):")
    samples = [r for r in section_j_rows if not r.get("is_probe")][:3]
    if not samples:
        print("     -- no non-probe rows available from the balanced demo")
    for i, row in enumerate(samples, 1):
        expl = (row.get("elite_explanation") or "").strip()
        if len(expl) > 480:
            expl = expl[:477].rstrip() + "..."
        print(
            f"\n     [{i}] verdict={row.get('verdict'):<15s} "
            f"action={row.get('recommended_action'):<12s} "
            f"evidence={row.get('evidence_basis')}"
        )
        print(f"         explanation: {expl}")

    print("\n  4. Schema confirmation (grouped output keys unchanged):")
    expected_groups = [
        "routing",
        "prediction",
        "attack",
        "enrichment",
        "analysis",
        "explanation",
        "explanation_metadata",
    ]
    expected_prediction_keys = [
        "verdict",
        "probability",
        "threshold",
        "threshold_mode",
        "confidence_level",
        "distance_from_threshold",
    ]
    try:
        demo_pipeline = RouterAnalystPipeline(
            model_dir=str(specialist_model_dir),
            min_route_confidence=args.router_min_confidence,
            ambiguity_margin=args.ambiguity_margin,
            allow_private_ip_enrichment=args.allow_private_ip_enrichment,
            multi_specialist_compare=args.multi_specialist_compare,
            debug_otx=False,
        )
        probe_rec = ds.X.iloc[0].to_dict()
        probe_pred = demo_pipeline.analyze(probe_rec, explanation_mode="elite")
        grouped = probe_pred.to_dict()
        groups_ok = all(k in grouped for k in expected_groups)
        pred_keys_ok = all(
            k in (grouped.get("prediction") or {}) for k in expected_prediction_keys
        )
        print(
            f"     top-level groups {expected_groups}: "
            f"{'OK' if groups_ok else 'MISMATCH'}"
        )
        print(
            f"     prediction keys {expected_prediction_keys}: "
            f"{'OK' if pred_keys_ok else 'MISMATCH'}"
        )
        print(
            f"     prediction.threshold_mode={grouped['prediction'].get('threshold_mode')} "
            f"threshold={grouped['prediction'].get('threshold')}"
        )
    except Exception as exc:
        print(
            f"     [skip] schema probe unavailable -- "
            f"{exc.__class__.__name__}: {exc}"
        )


def _balanced_sample(
    X: "pd.DataFrame",
    y_binary: "np.ndarray",
    sources: "np.ndarray",
    *,
    n_benign: int = 2,
    n_malicious: int = 3,
    random_state: int = 42,
) -> tuple:
    rng = np.random.RandomState(random_state)
    idx_benign = np.where(np.asarray(y_binary) == 0)[0]
    idx_malicious = np.where(np.asarray(y_binary) == 1)[0]
    pick_benign = (
        rng.choice(
            idx_benign,
            size=min(n_benign, len(idx_benign)),
            replace=False,
        )
        if len(idx_benign)
        else np.array([], dtype=int)
    )
    pick_malicious = (
        rng.choice(
            idx_malicious,
            size=min(n_malicious, len(idx_malicious)),
            replace=False,
        )
        if len(idx_malicious)
        else np.array([], dtype=int)
    )
    picked = np.concatenate([pick_benign, pick_malicious])
    rng.shuffle(picked)

    selected = X.iloc[picked]
    records = selected.to_dict(orient="records")
    return (
        records,
        np.asarray(sources)[picked].tolist(),
        np.asarray(y_binary)[picked].tolist(),
    )


def _build_public_ip_probes(
    real_records: List[Dict[str, Any]],
    real_sources: List[str],
) -> List[tuple]:
    probes: List[tuple] = []
    probe_configs = [
        ("8.8.8.8", "ip", "public-ip-8.8.8.8"),
        ("1.1.1.1", "ip", "public-ip-1.1.1.1"),
        ("example.com", "domain", "public-domain-example.com"),
    ]
    for (real_rec, real_src), (indicator, ioc_type, tag) in zip(
        zip(real_records, real_sources),
        probe_configs,
    ):
        probe = dict(real_rec)
        probe["indicator"] = indicator
        probe["ioc_type"] = ioc_type
        probes.append((probe, f"probe:{tag}", 1))
    return probes


def _build_otx_verification_report(
    rows: List[Dict[str, Any]],
    *,
    specialists: Dict[str, Any],
    router_min_confidence: float,
    ambiguity_margin: float,
) -> Dict[str, Any]:
    enrichment_counts: Counter = Counter()
    stage_counts: Counter = Counter()
    fallback_rows = 0
    evidence_counts: Counter = Counter()
    uncertainty_counts: Counter = Counter()
    routing_conf_values: List[float] = []

    for r in rows:
        if not r.get("enrichment_queried"):
            skip = r.get("enrichment_skip_reason") or "no_indicator_in_record"
            if skip == "private_ip_not_queryable":
                enrichment_counts["private_ioc_skipped"] += 1
            else:
                enrichment_counts["no_ioc"] += 1
        else:
            src = (r.get("enrichment_source") or "unknown").lower()
            if src == "live":
                enrichment_counts["enrichment_successful_live"] += 1
            elif src == "mock":
                enrichment_counts["enrichment_mock"] += 1
            elif src == "error":
                enrichment_counts["enrichment_errors"] += 1
            else:
                enrichment_counts["enrichment_other"] += 1

        stage_counts[r.get("stage") or "unknown"] += 1
        if r.get("fallback_used"):
            fallback_rows += 1
        evidence_counts[r.get("evidence_basis") or "unknown"] += 1
        uncertainty_counts[r.get("uncertainty_level") or "unknown"] += 1
        if isinstance(r.get("routing_confidence"), (int, float)):
            routing_conf_values.append(float(r["routing_confidence"]))

    mean_routing_conf = (
        sum(routing_conf_values) / len(routing_conf_values)
        if routing_conf_values
        else 0.0
    )

    elite_examples = [
        {
            "row": r.get("row"),
            "routed_to": r.get("routed_to"),
            "verdict": r.get("verdict"),
            "evidence_basis": r.get("evidence_basis"),
            "elite_explanation": r.get("elite_explanation"),
        }
        for r in rows[:2]
    ]

    return {
        "specialists_registered": sorted(specialists.keys()),
        "router_config": {
            "min_route_confidence": router_min_confidence,
            "ambiguity_margin": ambiguity_margin,
        },
        "enrichment_counts": dict(enrichment_counts),
        "routing_stage_counts": dict(stage_counts),
        "fallback_rows": fallback_rows,
        "evidence_basis_counts": dict(evidence_counts),
        "uncertainty_counts": dict(uncertainty_counts),
        "mean_routing_confidence": round(mean_routing_conf, 4),
        "section_j_rows": rows,
        "elite_examples": elite_examples,
    }


def _print_otx_report(report: Dict[str, Any]) -> None:
    print(f"\n  Specialists registered: {report['specialists_registered']}")
    print(
        f"  Router threshold={report['router_config']['min_route_confidence']:.2f}  "
        f"ambiguity_margin={report['router_config']['ambiguity_margin']:.2f}"
    )

    print("\n  OTX enrichment counts (Step 9 rows):")
    for key in (
        "no_ioc",
        "private_ioc_skipped",
        "enrichment_successful_live",
        "enrichment_mock",
        "enrichment_errors",
    ):
        print(f"    {key:<34s} {report['enrichment_counts'].get(key, 0):>4d}")

    print("\n  Routing stage counts:")
    for stage, n in sorted(report["routing_stage_counts"].items()):
        print(f"    {stage:<34s} {n:>4d}")
    print(f"    fallback_rows:                       {report['fallback_rows']}")
    print(
        f"    mean_routing_confidence:             {report['mean_routing_confidence']:.4f}"
    )

    print("\n  Evidence-basis counts:")
    for k, n in sorted(report["evidence_basis_counts"].items()):
        print(f"    {k:<34s} {n:>4d}")
    print("  Uncertainty-level counts:")
    for k, n in sorted(report["uncertainty_counts"].items()):
        print(f"    {k:<34s} {n:>4d}")


def _build_stability_summary(
    *,
    specialists: Dict[str, Any],
    router_eval: Dict[str, Any],
    otx_report: Dict[str, Any],
) -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []

    specialists_ok = bool(specialists)
    checks.append(
        {
            "name": "specialists_trained",
            "pass": specialists_ok,
            "detail": (
                f"registered: {sorted(specialists.keys())}"
                if specialists_ok
                else "no specialists found -- router has nothing to dispatch to"
            ),
        }
    )

    explicit_acc = (router_eval or {}).get("explicit_accuracy")
    explicit_ok = isinstance(explicit_acc, (int, float)) and explicit_acc >= 0.95
    checks.append(
        {
            "name": "router_explicit_accuracy_ge_0.95",
            "pass": bool(explicit_ok),
            "detail": (
                f"explicit_accuracy = {explicit_acc:.4f}"
                if isinstance(explicit_acc, (int, float))
                else "router evaluation did not run"
            ),
        }
    )

    enrichment_counts = (otx_report or {}).get("enrichment_counts") or {}
    enrichment_errors = int(enrichment_counts.get("enrichment_errors", 0))
    total_rows = sum(enrichment_counts.values()) if enrichment_counts else 0
    accounted = (
        int(enrichment_counts.get("no_ioc", 0))
        + int(enrichment_counts.get("private_ioc_skipped", 0))
        + int(enrichment_counts.get("enrichment_successful_live", 0))
        + int(enrichment_counts.get("enrichment_mock", 0))
    )
    enrichment_ok = (
        enrichment_errors == 0 and total_rows > 0 and accounted == total_rows
    )
    checks.append(
        {
            "name": "enrichment_zero_errors_and_fully_accounted",
            "pass": enrichment_ok,
            "detail": (
                f"errors={enrichment_errors}  accounted={accounted}/{total_rows}"
            ),
        }
    )

    ready = all(c["pass"] for c in checks)

    return {
        "data_source": "UNSW-NB15 (train+test CSV)",
        "readiness_checks": checks,
        "ready_for_next_specialist": ready,
    }


def _print_stability_summary(summary: Dict[str, Any]) -> None:
    print(f"\n  Data source: {summary['data_source']}")
    print("\n  Readiness checks:")
    for chk in summary["readiness_checks"]:
        tag = "PASS" if chk["pass"] else "FAIL"
        print(f"    [{tag}] {chk['name']}: {chk['detail']}")
    verdict = "YES" if summary["ready_for_next_specialist"] else "NO"
    print(f"\n  Ready for next specialist? {verdict}")


if __name__ == "__main__":
    main()
