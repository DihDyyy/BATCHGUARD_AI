"""ML Model Registry, Evaluation, Dataset Manifest, Training Runs, and Settings APIs."""

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.base import get_db
from app.database.models import AuditLog
from app.features.schema import get_feature_schema_metadata
from app.ml.inference import ml_inference_service

router = APIRouter(tags=["ML & System Ops"])


def _read_json_if_exists(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return None


@router.get("/models")
def list_models() -> dict[str, Any]:
    """List verified ML models synced from VMware with metadata and real metrics."""
    settings = get_settings()
    reg = ml_inference_service.get_registry()
    enriched: list[dict[str, Any]] = []
    for entry in reg.get("models", []):
        rel_path = entry.get("relative_path", "")
        meta_path = (settings.models_dir / rel_path).parent / "metadata.json"
        meta = _read_json_if_exists(meta_path) or {}
        enriched.append(
            {
                **entry,
                "cv_best_f1": meta.get("cv_best_f1"),
                "best_params": meta.get("best_params", {}),
                "validation_metrics": meta.get("validation_metrics"),
                "test_metrics": meta.get("test_metrics"),
                "trained_at": meta.get("trained_at"),
                "train_samples": meta.get("train_samples"),
                "validation_samples": meta.get("validation_samples"),
                "test_samples": meta.get("test_samples"),
            }
        )
    return {
        "schema_version": reg.get("schema_version"),
        "active_model_id": reg.get("active_model_id"),
        "updated_at": reg.get("updated_at"),
        "models": enriched,
    }


@router.post("/models/{model_id}/activate")
def activate_model(model_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Switch the active inference model in models/registry.json."""
    reg = ml_inference_service.set_active_model(model_id)
    db.add(
        AuditLog(
            event_type="MODEL_ACTIVATED",
            details_json=json.dumps({"active_model_id": model_id}),
        )
    )
    db.commit()
    return {"status": "activated", "active_model_id": reg.get("active_model_id")}


@router.get("/evaluation")
def get_evaluation_reports() -> dict[str, Any]:
    """Return real VMware evaluation reports and confusion matrix artifacts."""
    settings = get_settings()
    eval_dir = settings.models_dir / "reports" / "evaluation"
    cm_dir = settings.models_dir / "reports" / "confusion_matrix"
    comparison = _read_json_if_exists(eval_dir / "model_comparison.json")
    cm_files = sorted(p.name for p in cm_dir.glob("*.png")) if cm_dir.exists() else []
    return {
        "available": comparison is not None,
        "report": comparison,
        "confusion_matrices": cm_files,
    }


@router.get("/evaluation/confusion-matrix/{filename}")
def get_confusion_matrix_image(filename: str):
    """Serve a real Confusion Matrix PNG image synced from VMware."""
    safe = Path(filename).name
    settings = get_settings()
    target = settings.models_dir / "reports" / "confusion_matrix" / safe
    if not target.exists() or target.suffix.lower() != ".png":
        raise HTTPException(status_code=404, detail="Confusion matrix image not found.")
    return FileResponse(path=str(target), media_type="image/png")


@router.get("/datasets")
def get_dataset_manifest() -> dict[str, Any]:
    """Return real Windows Batch dataset manifest synced from VMware."""
    settings = get_settings()
    manifest = _read_json_if_exists(settings.models_dir / "reports" / "dataset_manifest.json")
    return {
        "available": manifest is not None,
        "manifest": manifest,
    }


@router.get("/training/runs")
def get_training_runs() -> dict[str, Any]:
    """Return real training run metadata and logs synced from VMware."""
    settings = get_settings()
    runs_dir = settings.models_dir / "reports" / "training_runs"
    logs_dir = settings.models_dir / "reports" / "logs"

    runs: list[dict[str, Any]] = []
    if runs_dir.exists():
        for p in sorted(runs_dir.glob("*.json"), reverse=True):
            data = _read_json_if_exists(p)
            if data:
                runs.append(data)

    logs: list[dict[str, str]] = []
    if logs_dir.exists():
        for p in sorted(logs_dir.glob("*.log"), reverse=True)[:10]:
            try:
                content = p.read_text(encoding="utf-8", errors="replace")
                logs.append({"filename": p.name, "content": content[-8000:]})
            except OSError:
                continue

    return {
        "available": bool(runs),
        "runs": runs,
        "logs": logs,
    }


@router.get("/settings")
def get_runtime_settings() -> dict[str, Any]:
    """Return non-secret application settings (API keys are never exposed)."""
    settings = get_settings()
    reg = ml_inference_service.get_registry()
    return {
        "app_name": settings.app_name,
        "app_version": settings.app_version,
        "environment": settings.env,
        "security": {
            "allowed_extensions": settings.allowed_extensions,
            "max_upload_size_bytes": settings.max_upload_size_bytes,
            "analysis_timeout_seconds": settings.analysis_timeout_seconds,
            "allowed_encodings": settings.allowed_encodings,
            "never_execute_uploaded_files": True,
        },
        "feature_schema": get_feature_schema_metadata(),
        "ml_registry": {
            "active_model_id": reg.get("active_model_id"),
            "registered_models_count": len(reg.get("models", [])),
        },
        "ai_agent": {
            "framework": "LangGraph ReAct",
            "llm_provider": settings.llm_provider,
            "llm_model": settings.llm_model or "(not set)",
            "llm_configured": settings.is_llm_configured,
            "execution_mode": "llm_react" if settings.is_llm_configured else "deterministic_react",
            "max_iterations": settings.agent_max_iterations,
            "api_key_stored_in_source": False,
        },
    }
