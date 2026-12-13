"""Integration tests for Phase 1 FastAPI health and system status endpoints."""

from fastapi.testclient import TestClient

from app.main import app


def test_root_endpoint() -> None:
    with TestClient(app) as client:
        response = client.get("/")
    assert response.status_code == 200
    body = response.json()
    assert body["service"] == "BatchGuard AI"
    assert body["health"] == "/api/v1/health"


def test_health_endpoint() -> None:
    with TestClient(app) as client:
        response = client.get("/api/v1/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["app_name"] == "BatchGuard AI"
    assert body["version"] == "0.1.0"


def test_system_status_endpoint_returns_real_state() -> None:
    with TestClient(app) as client:
        response = client.get("/api/v1/system/status")
    assert response.status_code == 200
    body = response.json()
    assert body["backend"]["status"] == "ready"
    assert body["database"]["status"] == "ready"
    assert body["ml_model"]["status"] in {"ready", "not_loaded"}
    assert body["ai_agent"]["status"] in {"ready", "unconfigured"}
    assert body["analysis_counts"]["total"] >= 0
