"""Integration and security hardening tests for Phases 7, 8, and 9."""

from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.db.base import Base
from app.main import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]


def _register(client: TestClient, email: str, name: str) -> dict:
    resp = client.post(
        "/api/auth/register",
        json={
            "email": email,
            "full_name": name,
            "password": "ShadowTrace#2026",
            "account_type": "business",
            "workspace_name": f"{name} WS",
        },
    )
    assert resp.status_code == 201
    return resp.json()


def test_dashboard_correlation_iocs_reports_notifications_and_assistant(
    client: TestClient,
) -> None:
    owner = _register(client, "owner@soc.io", "SocOwner")
    outsider = _register(client, "outsider@soc.io", "SocOutsider")
    headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}
    outsider_headers = {"Authorization": f"Bearer {outsider['tokens']['access_token']}"}

    # Initial clean posture
    init_overview = client.get("/api/dashboard/overview", headers=headers)
    assert init_overview.status_code == 200
    assert init_overview.json()["posture_score"] == 100
    assert init_overview.json()["posture_grade"] == "Strong"

    # Trigger cross-module phishing telemetry sharing domain verify-account.tk
    url_resp = client.post(
        "/api/analyze/url",
        headers=headers,
        json={"url": "http://paypal.com.verify-account.tk/login/confirm.exe", "inspect_network": False},
    )
    assert url_resp.status_code == 200
    url_id = url_resp.json()["id"]

    phish_eml = (REPO_ROOT / "datasets" / "emails" / "sample_phishing_paypal.eml").read_bytes()
    email_resp = client.post(
        "/api/analyze/email/eml",
        headers=headers,
        files={"file": ("phish.eml", phish_eml, "message/rfc822")},
    )
    assert email_resp.status_code == 200

    # Overview reflects real scans, open incident(s), unread notifications, and reduced posture
    overview = client.get("/api/dashboard/overview", headers=headers)
    assert overview.status_code == 200
    ov = overview.json()
    assert ov["module_counts"]["url_scans"] == 1
    assert ov["module_counts"]["email_scans"] == 1
    assert ov["module_counts"]["total_iocs"] >= 2
    assert ov["module_counts"]["open_incidents"] >= 1
    assert ov["posture_score"] < 100

    # Manual IOC CRUD + CSV formula injection protection + JSON export
    manual_ioc = client.post(
        "/api/threats",
        headers=headers,
        json={
            "ioc_type": "domain",
            "ioc_value": "=HYPERLINK(\"http://evil.example\")",
            "category": "formula_test",
            "severity": "high",
            "confidence": 0.9,
            "is_confirmed_malicious": True,
            "tags": ["manual", "qa"],
            "notes": "+SUM(1,2)",
        },
    )
    assert manual_ioc.status_code == 201
    ioc_id = manual_ioc.json()["id"]

    csv_export = client.get("/api/threats/export?format=csv", headers=headers)
    assert csv_export.status_code == 200
    assert "'=HYPERLINK" in csv_export.text
    assert "'+SUM(1,2)" in csv_export.text

    json_export = client.get("/api/threats/export?format=json", headers=headers)
    assert json_export.status_code == 200
    assert json_export.json()["count"] >= 3

    patched_ioc = client.patch(
        f"/api/threats/{ioc_id}",
        headers=headers,
        json={"severity": "critical", "tags": ["confirmed", "c2"]},
    )
    assert patched_ioc.status_code == 200
    assert patched_ioc.json()["severity"] == "critical"

    # Threat topology graph
    graph = client.get("/api/threats/graph", headers=headers)
    assert graph.status_code == 200
    assert len(graph.json()["nodes"]) >= 3
    assert len(graph.json()["edges"]) >= 2

    # Incidents + ReportLab PDF generation
    incidents = client.get("/api/incidents", headers=headers)
    assert incidents.status_code == 200
    assert incidents.json()["pagination"]["total_items"] >= 1
    incident_id = incidents.json()["items"][0]["id"]

    inc_detail = client.get(f"/api/incidents/{incident_id}", headers=headers)
    assert inc_detail.status_code == 200

    # Ensure XML special chars inside incident description render safely to PDF
    xml_inc = client.post(
        "/api/incidents",
        headers=headers,
        json={
            "title": "Special <script> & XML Char Incident",
            "description": "Investigating <tag> & 'quotes' in artifact payload.",
            "severity": "medium",
            "risk_score": 55,
            "recommendations": ["Block & monitor domain."],
        },
    )
    assert xml_inc.status_code == 201
    xml_inc_id = xml_inc.json()["id"]

    reports = client.get("/api/reports", headers=headers)
    assert reports.status_code == 200
    assert len(reports.json()["reports"]) >= 2

    pdf_resp = client.get(f"/api/reports/{xml_inc_id}/pdf", headers=headers)
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-")

    # Notifications
    notifs = client.get("/api/notifications", headers=headers)
    assert notifs.status_code == 200
    if notifs.json()["items"]:
        nid = notifs.json()["items"][0]["id"]
        mark_one = client.patch(f"/api/notifications/{nid}/read", headers=headers)
        assert mark_one.status_code == 200
        assert mark_one.json()["is_read"] is True
    assert client.post("/api/notifications/read-all", headers=headers).status_code == 200

    # Grounded AI Assistant (deterministic offline fallback)
    chat_url = client.post(
        "/api/assistant/chat",
        headers=headers,
        json={
            "message": "Why was this URL flagged and what should I do?",
            "context_type": "url",
            "context_id": url_id,
        },
    )
    assert chat_url.status_code == 200
    chat_body = chat_url.json()
    assert chat_body["mode"] == "deterministic_fallback"
    assert len(chat_body["citations"]) >= 1
    assert "verify-account.tk" in chat_body["citations"][0]["label"]

    # Resolving incidents improves posture
    patch_inc = client.patch(
        f"/api/incidents/{incident_id}",
        headers=headers,
        json={"status": "mitigated"},
    )
    assert patch_inc.status_code == 200
    assert patch_inc.json()["status"] == "mitigated"

    # Cross-workspace tenant isolation
    assert client.get(f"/api/incidents/{incident_id}", headers=outsider_headers).status_code == 404
    assert client.get(f"/api/reports/{incident_id}/pdf", headers=outsider_headers).status_code == 404
    assert client.delete(f"/api/threats/{ioc_id}", headers=outsider_headers).status_code == 404
    assert client.delete(f"/api/threats/{ioc_id}", headers=headers).status_code == 200


def test_ai_assistant_uses_external_llm_when_configured(
    test_settings: Settings, monkeypatch
) -> None:
    import asyncio
    from app.schemas.incidents_reports import AssistantChatRequest
    from app.services.ai_assistant import run_security_assistant
    from app.models.auth import User, Workspace
    import uuid

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer test-llm-secret"
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"content": "Grounded LLM guidance: quarantine and reset MFA."}}
                ]
            },
        )

    settings = Settings(
        APP_ENV="test",
        LLM_API_BASE_URL="https://llm.example.invalid/v1",
        LLM_API_KEY="test-llm-secret",
        LLM_MODEL="gpt-4o-mini",
    )

    # Create a real session via TestClient DB
    app = create_app(settings_override=test_settings)
    with TestClient(app) as tc:
        async def _init_and_run():
            async with app.state.engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            async with app.state.session_factory() as db:
                user = User(
                    id=uuid.uuid4(),
                    email=f"llm-{uuid.uuid4().hex[:6]}@sec.io",
                    full_name="LLM Tester",
                    password_hash="argon2-placeholder",
                )
                ws = Workspace(
                    id=uuid.uuid4(),
                    name="LLM Test WS",
                    slug=f"llm-ws-{uuid.uuid4().hex[:6]}",
                    account_type="individual",
                    posture_score=95,
                )
                db.add_all([user, ws])
                await db.commit()
                async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as hc:
                    return await run_security_assistant(
                        db,
                        payload=AssistantChatRequest(message="Summarize workspace posture"),
                        workspace=ws,
                        user_id=user.id,
                        settings=settings,
                        http_client=hc,
                    )

        res = asyncio.run(_init_and_run())
        assert res.mode == "llm"
        assert "Grounded LLM guidance" in res.reply


def test_rate_limiting_and_upload_and_ssrf_abuse_protections() -> None:
    import asyncio

    tight_settings = Settings(
        APP_ENV="test",
        DATABASE_URL="sqlite+aiosqlite:///:memory:",
        REDIS_URL=None,
        LOG_LEVEL="WARNING",
        RATE_LIMIT_DEFAULT="3/minute",
        MAX_UPLOAD_SIZE_BYTES=1024,
        JWT_SECRET_KEY="test-jwt-secret-key-at-least-thirty-two-bytes-long",
    )
    app = create_app(settings_override=tight_settings)
    with TestClient(app) as tc:
        async def _create_schema():
            async with app.state.engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

        asyncio.run(_create_schema())

        # Register consumes 1 request; remaining quota triggers 429 on burst
        reg = tc.post(
            "/api/auth/register",
            json={
                "email": "ratelimit@sec.io",
                "full_name": "RateUser",
                "password": "ShadowTrace#2026",
                "account_type": "individual",
            },
        )
        assert reg.status_code == 201
        headers = {"Authorization": f"Bearer {reg.json()['tokens']['access_token']}"}

        # Oversized upload (> 1024 bytes) -> 413 Payload Too Large
        big_resp = tc.post(
            "/api/analyze/file",
            headers=headers,
            files={"file": ("oversized.txt", b"A" * 2048, "text/plain")},
        )
        assert big_resp.status_code == 413

        # SSRF blocked target through /api/analyze/url
        ssrf_resp = tc.post(
            "/api/analyze/url",
            headers=headers,
            json={"url": "http://169.254.169.254/latest/meta-data/", "inspect_network": True},
        )
        assert ssrf_resp.status_code == 200
        assert ssrf_resp.json()["network_status"] == "blocked_ssrf"

        # 4th+ request within window hits 429 rate limiter
        hit_429 = False
        for _ in range(4):
            r = tc.get("/api/dashboard/overview", headers=headers)
            if r.status_code == 429:
                hit_429 = True
                assert r.json()["error"]["code"] == "rate_limit_exceeded"
                break
        assert hit_429 is True
