"""Machine Learning Training Pipeline for VMware Guest (C:\BATCHGUARD_AI).

Trains and tunes three experimental models on the Windows Batch dataset:
  1. TF-IDF + SVM (calibrated LinearSVC on Batch script text n-grams)
  2. Random Forest (on versioned 46-dim feature schema)
  3. LightGBM (on versioned 46-dim feature schema)

Records real cross-validation, validation, and test metrics with SHA-256 checksums.
"""

import argparse
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GridSearchCV, StratifiedKFold
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

from app.features.schema import (
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    get_feature_schema_hash,
)
from app.ml.dataset_builder import build_dataset


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _compute_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: np.ndarray,
    inference_ms_per_sample: float,
    training_time_sec: float,
) -> dict[str, Any]:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    try:
        auc = float(roc_auc_score(y_true, y_prob))
    except ValueError:
        auc = 0.0

    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(auc, 4),
        "false_positive_rate": round(float(fpr), 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "training_time_seconds": round(float(training_time_sec), 4),
        "inference_time_ms_per_sample": round(float(inference_ms_per_sample), 4),
    }


def _load_split_texts(data_dir: Path, df: pd.DataFrame) -> list[str]:
    texts: list[str] = []
    for rel in df["rel_path"]:
        p = data_dir / str(rel)
        texts.append(p.read_text(encoding="utf-8", errors="replace"))
    return texts


def _train_single_model(
    model_type: str,
    vm_root: Path,
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
    seed: int,
    version: str = "v1.0.0",
) -> dict[str, Any]:
    data_dir = vm_root / "data"
    y_train = train_df["label"].to_numpy(dtype=int)
    y_val = val_df["label"].to_numpy(dtype=int)
    y_test = test_df["label"].to_numpy(dtype=int)

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    t0 = time.perf_counter()

    if model_type == "svm":
        x_train = _load_split_texts(data_dir, train_df)
        x_val = _load_split_texts(data_dir, val_df)
        x_test = _load_split_texts(data_dir, test_df)

        pipe = Pipeline(
            [
                (
                    "tfidf",
                    TfidfVectorizer(
                        analyzer="char_wb",
                        ngram_range=(2, 4),
                        max_features=3000,
                        lowercase=True,
                    ),
                ),
                (
                    "clf",
                    CalibratedClassifierCV(
                        estimator=LinearSVC(random_state=seed, max_iter=3000),
                        cv=3,
                    ),
                ),
            ]
        )
        grid = GridSearchCV(
            pipe,
            param_grid={
                "tfidf__max_features": [2000, 4000],
                "clf__estimator__C": [0.5, 1.0, 2.0],
            },
            cv=cv,
            scoring="f1",
            n_jobs=1,
        )
        grid.fit(x_train, y_train)
        best_model = grid.best_estimator_
        input_mode = "raw_text_tfidf"
        model_display = "TF-IDF + Calibrated Linear SVM"
    elif model_type == "random_forest":
        x_train = train_df[list(FEATURE_NAMES)].to_numpy(dtype=float)
        x_val = val_df[list(FEATURE_NAMES)].to_numpy(dtype=float)
        x_test = test_df[list(FEATURE_NAMES)].to_numpy(dtype=float)

        rf = RandomForestClassifier(random_state=seed, class_weight="balanced")
        grid = GridSearchCV(
            rf,
            param_grid={
                "n_estimators": [100, 200],
                "max_depth": [None, 10, 20],
                "min_samples_leaf": [1, 2],
            },
            cv=cv,
            scoring="f1",
            n_jobs=1,
        )
        grid.fit(x_train, y_train)
        best_model = grid.best_estimator_
        input_mode = "feature_vector"
        model_display = "Random Forest Classifier"
    elif model_type == "lightgbm":
        x_train = train_df[list(FEATURE_NAMES)].to_numpy(dtype=float)
        x_val = val_df[list(FEATURE_NAMES)].to_numpy(dtype=float)
        x_test = test_df[list(FEATURE_NAMES)].to_numpy(dtype=float)

        lgbm = LGBMClassifier(
            random_state=seed,
            class_weight="balanced",
            verbose=-1,
        )
        grid = GridSearchCV(
            lgbm,
            param_grid={
                "n_estimators": [100, 200],
                "max_depth": [-1, 6, 10],
                "learning_rate": [0.05, 0.1],
            },
            cv=cv,
            scoring="f1",
            n_jobs=1,
        )
        grid.fit(x_train, y_train)
        best_model = grid.best_estimator_
        input_mode = "feature_vector"
        model_display = "LightGBM Classifier"
    else:
        raise ValueError(f"Unsupported model_type: {model_type}")

    train_elapsed = time.perf_counter() - t0

    # Validation metrics
    t_val = time.perf_counter()
    val_prob = best_model.predict_proba(x_val)[:, 1]
    val_pred = (val_prob >= 0.5).astype(int)
    val_inf_ms = ((time.perf_counter() - t_val) * 1000.0) / max(1, len(y_val))
    val_metrics = _compute_metrics(y_val, val_pred, val_prob, val_inf_ms, train_elapsed)

    # Test metrics
    t_test = time.perf_counter()
    test_prob = best_model.predict_proba(x_test)[:, 1]
    test_pred = (test_prob >= 0.5).astype(int)
    test_inf_ms = ((time.perf_counter() - t_test) * 1000.0) / max(1, len(y_test))
    test_metrics = _compute_metrics(y_test, test_pred, test_prob, test_inf_ms, train_elapsed)

    # Save model artifact + metadata
    out_dir = vm_root / "models" / model_type / version
    out_dir.mkdir(parents=True, exist_ok=True)
    model_file = "model.joblib"
    model_path = out_dir / model_file
    joblib.dump(
        {
            "model": best_model,
            "model_type": model_type,
            "input_mode": input_mode,
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "feature_schema_sha256": get_feature_schema_hash(),
            "feature_names": list(FEATURE_NAMES),
        },
        model_path,
    )
    model_sha = _file_sha256(model_path)

    model_id = f"{model_type}_{version}"
    metadata = {
        "model_id": model_id,
        "model_name": model_display,
        "model_type": model_type,
        "version": version,
        "input_mode": input_mode,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_schema_sha256": get_feature_schema_hash(),
        "model_file": model_file,
        "sha256": model_sha,
        "best_params": {str(k): str(v) for k, v in grid.best_params_.items()},
        "cv_best_f1": round(float(grid.best_score_), 4),
        "validation_metrics": val_metrics,
        "test_metrics": test_metrics,
        "train_samples": int(len(train_df)),
        "validation_samples": int(len(val_df)),
        "test_samples": int(len(test_df)),
        "random_seed": seed,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }

    (out_dir / "metadata.json").write_text(
        json.dumps(metadata, indent=2), encoding="utf-8"
    )

    metrics_dir = vm_root / "reports" / "metrics"
    metrics_dir.mkdir(parents=True, exist_ok=True)
    (metrics_dir / f"{model_id}_metrics.json").write_text(
        json.dumps(metadata, indent=2), encoding="utf-8"
    )

    print(
        f"[TRAIN] {model_id}: CV_F1={metadata['cv_best_f1']} | "
        f"Test Acc={test_metrics['accuracy']} Prec={test_metrics['precision']} "
        f"Rec={test_metrics['recall']} F1={test_metrics['f1_score']} "
        f"AUC={test_metrics['roc_auc']} FPR={test_metrics['false_positive_rate']} "
        f"Time={test_metrics['training_time_seconds']}s"
    )
    return metadata


def run_training_pipeline(
    vm_root: Path,
    model_type: str = "all",
    seed: int = 42,
) -> dict[str, Any]:
    """Run full preprocessing, dataset build (if needed), and model training on VMware."""
    if str(vm_root).startswith("\\\\"):
        raise ValueError("Refusing to train on a UNC / Shared Folder path.")

    data_dir = vm_root / "data"
    train_csv = data_dir / "train" / "features.csv"
    val_csv = data_dir / "validation" / "features.csv"
    test_csv = data_dir / "test" / "features.csv"

    if not (train_csv.exists() and val_csv.exists() and test_csv.exists()):
        print("[TRAIN] Processed splits not found; building dataset first...")
        build_dataset(vm_root, seed=seed)

    train_df = pd.read_csv(train_csv)
    val_df = pd.read_csv(val_csv)
    test_df = pd.read_csv(test_csv)

    models_to_run = (
        ["svm", "random_forest", "lightgbm"] if model_type == "all" else [model_type]
    )

    run_id = datetime.now(timezone.utc).strftime("run_%Y%m%d_%H%M%S")
    run_results = []
    for mt in models_to_run:
        res = _train_single_model(mt, vm_root, train_df, val_df, test_df, seed=seed)
        run_results.append(res)

    runs_dir = vm_root / "training_runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    run_summary = {
        "run_id": run_id,
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "seed": seed,
        "models": run_results,
    }
    (runs_dir / f"{run_id}.json").write_text(
        json.dumps(run_summary, indent=2), encoding="utf-8"
    )
    return run_summary


def main() -> None:
    parser = argparse.ArgumentParser(description="BatchGuard AI VMware ML training pipeline.")
    parser.add_argument("--vm-root", type=Path, default=Path(r"C:\BATCHGUARD_AI"))
    parser.add_argument(
        "--model-type",
        choices=["all", "svm", "random_forest", "lightgbm"],
        default="all",
    )
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    run_training_pipeline(args.vm_root, model_type=args.model_type, seed=args.seed)


if __name__ == "__main__":
    main()
