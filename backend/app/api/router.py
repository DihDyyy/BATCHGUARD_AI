"""Primary v1 API router aggregating all BatchGuard AI domain sub-routers."""

from fastapi import APIRouter

from app.api.analysis import router as analysis_router
from app.api.health import router as health_router
from app.api.ml_ops import router as ml_ops_router

api_router = APIRouter()
api_router.include_router(health_router)
api_router.include_router(analysis_router)
api_router.include_router(ml_ops_router)
