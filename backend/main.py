"""Uvicorn entry point for running BatchGuard AI Backend locally."""

import uvicorn

from app.core.config import get_settings
from app.main import app

__all__ = ["app"]


if __name__ == "__main__":
    settings = get_settings()
    uvicorn.run(
        "app.main:app",
        host=settings.host,
        port=settings.port,
        reload=settings.env == "development",
    )
