"""Integration tests for Phase 1 health, readiness, security headers, and errors."""

from fastapi.testclient import TestClient


def test_health_endpoint_returns_phase_3_metadata(client: TestClient) -> None:
    response = client.get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["app"] == "ShadowTrace"
    assert body["environment"] == "test"
    assert "Phase 3" in body["phase"]
    assert "timestamp" in body


def test_readiness_endpoint_verifies_database_connectivity(client: TestClient) -> None:
    response = client.get("/api/ready")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ready"
    assert body["database"]["status"] == "healthy"
    assert body["redis"]["status"] == "not_configured"


def test_readiness_returns_503_when_database_probe_fails(
    client: TestClient, monkeypatch
) -> None:
    async def broken_probe(_engine):
        return False, "connection refused"

    monkeypatch.setattr("app.api.routes.health.check_database_health", broken_probe)
    response = client.get("/api/ready")
    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "degraded"
    assert body["database"]["status"] == "unhealthy"
    assert body["database"]["detail"] == "connection refused"


def test_architecture_status_reports_truthful_module_phases(client: TestClient) -> None:
    response = client.get("/api/system/architecture")
    assert response.status_code == 200
    body = response.json()
    assert body["current_phase"] == 3
    assert len(body["modules"]) == 10
    status_by_id = {m["id"]: m["status"] for m in body["modules"]}
    assert status_by_id["auth"] == "active"
    assert status_by_id["settings"] == "active"
    assert status_by_id["url-analyzer"] == "active"
    assert status_by_id["file-analyzer"] == "planned"


def test_security_headers_and_request_id_are_enforced(client: TestClient) -> None:
    response = client.get("/api/health", headers={"X-Request-ID": "trace-req-001"})
    assert response.status_code == 200
    assert response.headers["X-Request-ID"] == "trace-req-001"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert response.headers["Cache-Control"] == "no-store"


def test_unknown_route_returns_standard_error_envelope(client: TestClient) -> None:
    response = client.get("/api/nonexistent-endpoint")
    assert response.status_code == 404
    body = response.json()
    assert body["error"]["code"] == "http_error"
    assert body["error"]["request_id"]
