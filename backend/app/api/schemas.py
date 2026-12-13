"""Pydantic response schemas for Phase 1 health and system status APIs."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class HealthResponse(BaseModel):
    """Basic liveness and readiness response."""

    status: Literal["ok", "degraded"]
    app_name: str
    version: str
    environment: str
    timestamp: datetime


class ComponentStatus(BaseModel):
    """Real status of an individual BatchGuard AI subsystem."""

    status: Literal["ready", "not_loaded", "unconfigured", "error"]
    detail: str


class SystemStatusResponse(BaseModel):
    """Aggregated status of Backend, Database, ML Model Registry, and AI Agent."""

    app_name: str
    version: str
    backend: ComponentStatus
    database: ComponentStatus
    ml_model: ComponentStatus
    ai_agent: ComponentStatus
    analysis_counts: dict[str, int]
    timestamp: datetime
