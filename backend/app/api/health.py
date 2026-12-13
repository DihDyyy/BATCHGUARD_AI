"""Health and real system status endpoints."""

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.schemas import ComponentStatus, HealthResponse, SystemStatusResponse
from app.core.config import get_settings
from app.database.base import check_db_connection, get_db
from app.database.models import AnalysisRecord

router = APIRouter(tags=["System"])


def _inspect_ml_registry() -> ComponentStatus:
    """Inspect real model registry file without fabricating any model state."""
    settings = get_settings()
    registry_path = settings.model_registry_path
    if not registry_path.exists():
        return ComponentStatus(
            status="not_loaded",
            detail="Model registry file not found. Train and sync a model from VMware.",
        )

    try:
        data = json.loads(registry_path.read_text(encoding="utf-8-sig"))
        models = data.get("models", [])
        active_id = data.get("active_model_id")
        if active_id and models:
            return ComponentStatus(
                status="ready",
                detail=f"Active model '{active_id}' registered ({len(models)} total).",
            )
        return ComponentStatus(
            status="not_loaded",
            detail=f"No active model loaded ({len(models)} registered in registry).",
        )
    except Exception as exc:
        return ComponentStatus(
            status="error",
            detail=f"Failed to read model registry: {exc}",
        )


def _inspect_agent_status() -> ComponentStatus:
    """Inspect LLM configuration without ever leaking secrets."""
    settings = get_settings()
    if settings.is_llm_configured:
        return ComponentStatus(
            status="ready",
            detail=f"Configured provider '{settings.llm_provider}' (model: {settings.llm_model}).",
        )
    return ComponentStatus(
        status="unconfigured",
        detail="LLM provider not configured. Set BATCHGUARD_LLM_PROVIDER, BATCHGUARD_LLM_MODEL, and API key in environment.",
    )


@router.get("/health", response_model=HealthResponse)
def get_health() -> HealthResponse:
    """Return service health status."""
    settings = get_settings()
    db_ok = check_db_connection()
    return HealthResponse(
        status="ok" if db_ok else "degraded",
        app_name=settings.app_name,
        version=settings.app_version,
        environment=settings.env,
        timestamp=datetime.now(timezone.utc),
    )


@router.get("/system/status", response_model=SystemStatusResponse)
def get_system_status(db: Session = Depends(get_db)) -> SystemStatusResponse:
    """Return live status of Backend, Database, ML Model Registry, AI Agent, and real DB counts."""
    settings = get_settings()
    db_ok = check_db_connection()

    counts = {
        "total": 0,
        "Benign": 0,
        "Suspicious": 0,
        "Malicious": 0,
        "Unknown": 0,
    }
    if db_ok:
        rows = db.execute(
            select(AnalysisRecord.classification, func.count(AnalysisRecord.id)).group_by(
                AnalysisRecord.classification
            )
        ).all()
        for label, count in rows:
            counts["total"] += count
            if label in counts:
                counts[label] = count

    return SystemStatusResponse(
        app_name=settings.app_name,
        version=settings.app_version,
        backend=ComponentStatus(status="ready", detail="FastAPI service running."),
        database=ComponentStatus(
            status="ready" if db_ok else "error",
            detail="SQLite connected." if db_ok else "Database connection failed.",
        ),
        ml_model=_inspect_ml_registry(),
        ai_agent=_inspect_agent_status(),
        analysis_counts=counts,
        timestamp=datetime.now(timezone.utc),
    )
