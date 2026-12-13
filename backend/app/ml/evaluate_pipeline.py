"""Evaluation Pipeline for VMware Guest (C:\BATCHGUARD_AI).

Evaluates trained models on the held-out Test split, exports Confusion Matrix PNGs
using Matplotlib + Seaborn, and writes real JSON & CSV comparison reports.
"""

import argparse
import csv
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from app.features.schema import FEATURE_NAMES


def _save_confusion_matrix_plot(cm: np.ndarray, title: str, out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(5, 4), dpi=140)
    sns.heatmap(
        cm,
        annot=True,
        fmt="d",
        cmap="Blues",
        xticklabels=["Benign", "Malicious"],
        yticklabels=["Benign", "Malicious"],
        ax=ax,
    )
    ax.set_xlabel("Predicted Label")
    ax.set_ylabel("True Label")
    ax.set_title(title)
    plt.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def run_evaluation(
    vm_root: Path,
    test_dir: Path | None = None,
    model_path: Path | None = None,
) -> dict[str, Any]:
    """Evaluate all trained models (or one specific model) on the Test set."""
    if str(vm_root).startswith("\\\\"):
        raise ValueError("Refusing to evaluate on a UNC / Shared Folder path.")

    data_dir = vm_root / "data"
    t_dir = test_dir if test_dir is not None else (data_dir / "test")
    test_csv = t_dir / "features.csv"
    if not test_csv.exists():
        raise FileNotFoundError(f"Test split not found: {test_csv}")

    test_df = pd.read_csv(test_csv)
    y_test = test_df["label"].to_numpy(dtype=int)
    test_texts = [
        (data_dir / str(rel)).read_text(encoding="utf-8", errors="replace")
        for rel in test_df["rel_path"]
    ]
    x_test_vec = test_df[list(FEATURE_NAMES)].to_numpy(dtype=float)

    model_files = (
        [model_path]
        if model_path is not None
        else sorted((vm_root / "models").rglob("model.joblib"))
    )
    if not model_files:
        raise FileNotFoundError(f"No model.joblib artifacts found under {vm_root / 'models'}")

    rows: list[dict[str, Any]] = []
    cm_dir = vm_root / "reports" / "confusion_matrix"
    eval_dir = vm_root / "reports" / "evaluation"
    eval_dir.mkdir(parents=True, exist_ok=True)

    for mfile in model_files:
        bundle = joblib.load(mfile)
        meta_file = mfile.parent / "metadata.json"
        meta = json.loads(meta_file.read_text(encoding="utf-8")) if meta_file.exists() else {}

        model = bundle["model"]
        input_mode = bundle.get("input_mode", "feature_vector")
        model_id = meta.get("model_id", mfile.parent.name)
        model_name = meta.get("model_name", model_id)
        model_type = meta.get("model_type", bundle.get("model_type", "unknown"))

        x_in = test_texts if input_mode == "raw_text_tfidf" else x_test_vec
        t0 = time.perf_counter()
        probs = model.predict_proba(x_in)[:, 1]
        preds = (probs >= 0.5).astype(int)
        inf_ms = ((time.perf_counter() - t0) * 1000.0) / max(1, len(y_test))

        cm = confusion_matrix(y_test, preds, labels=[0, 1])
        tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        try:
            auc = float(roc_auc_score(y_test, probs))
        except ValueError:
            auc = 0.0

        cm_png = cm_dir / f"{model_id}_confusion_matrix.png"
        _save_confusion_matrix_plot(cm, f"Confusion Matrix — {model_name}", cm_png)

        row = {
            "model_id": model_id,
            "model_name": model_name,
            "model_type": model_type,
            "version": meta.get("version", "v1.0.0"),
            "feature_schema_version": bundle.get("feature_schema_version", "1.0.0"),
            "accuracy": round(float(accuracy_score(y_test, preds)), 4),
            "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, preds, zero_division=0)), 4),
            "roc_auc": round(auc, 4),
            "false_positive_rate": round(float(fpr), 4),
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
            "training_time_seconds": meta.get("test_metrics", {}).get("training_time_seconds", 0.0),
            "inference_time_ms_per_sample": round(float(inf_ms), 4),
            "confusion_matrix_png": str(cm_png.name),
        }
        rows.append(row)
        print(
            f"[EVAL] {model_id}: Acc={row['accuracy']} F1={row['f1_score']} "
            f"AUC={row['roc_auc']} FPR={row['false_positive_rate']} Inf={row['inference_time_ms_per_sample']}ms"
        )

    report = {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "test_samples": int(len(test_df)),
        "models": rows,
    }
    (eval_dir / "model_comparison.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )

    csv_path = eval_dir / "model_comparison.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    print(f"[EVAL] Exported reports to {eval_dir}")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate BatchGuard AI ML models on VMware.")
    parser.add_argument("--vm-root", type=Path, default=Path(r"C:\BATCHGUARD_AI"))
    parser.add_argument("--test-dir", type=Path, default=None)
    parser.add_argument("--model-path", type=Path, default=None)
    args = parser.parse_args()
    run_evaluation(args.vm_root, test_dir=args.test_dir, model_path=args.model_path)


if __name__ == "__main__":
    main()
