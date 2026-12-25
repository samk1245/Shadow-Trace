"""Integration tests for extended ShadowTrace features: workers, batch URL, IOC import/lookup, incident IOC linking, workspace PDF, and AI login grounding."""

from pathlib import Path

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


def test_background_worker_lifecycle_and_telemetry() -> None:
    import asyncio

    worker_settings = Settings(
        APP_ENV="test",
        DATABASE_URL="sqlite+aiosqlite:///:memory:",
        REDIS_URL=None,
        LOG_LEVEL="WARNING",
        ENABLE_BACKGROUND_WORKERS=True,
        WORKER_SWEEP_INTERVAL_SECONDS=30,
        JWT_SECRET_KEY="test-jwt-secret-key-at-least-thirty-two-bytes-long",
    )
    app = create_app(settings_override=worker_settings)
    with TestClient(app) as tc:
        async def _create_schema() -> None:
            async with app.state.engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

        asyncio.run(_create_schema())

        reg = tc.post(
            "/api/auth/register",
            json={
                "email": "worker@sec.io",
                "full_name": "WorkerTester",
                "password": "ShadowTrace#2026",
                "account_type": "individual",
            },
        )
        assert reg.status_code == 201

        sweep_summary = asyncio.run(
            app.state.sweep_worker.run_once(app.state.session_factory)
        )
        assert sweep_summary["workspaces_scanned"] >= 1

        status_resp = tc.get("/api/system/workers")
        assert status_resp.status_code == 200
        body = status_resp.json()
        assert body["enabled"] is True
        assert body["interval_seconds"] == 30
        assert body["sweeps_completed"] >= 1
        assert body["last_workspaces_scanned"] >= 1


def test_bulk_url_batch_analysis_and_rbac(client: TestClient) -> None:
    owner = _register(client, "batch-owner@sec.io", "BatchOwner")
    viewer = _register(client, "batch-viewer@sec.io", "BatchViewer")
    owner_headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}
    ws_id = owner["active_workspace"]["id"]

    assert (
        client.post(
            "/api/settings/members",
            headers=owner_headers,
            json={"email": "batch-viewer@sec.io", "role": "viewer"},
        ).status_code
        == 201
    )
    switched = client.post(
        "/api/auth/switch-workspace",
        headers={"Authorization": f"Bearer {viewer['tokens']['access_token']}"},
        json={"workspace_id": ws_id},
    )
    viewer_headers = {"Authorization": f"Bearer {switched.json()['tokens']['access_token']}"}

    # Viewer cannot submit batch URL scans
    assert (
        client.post(
            "/api/analyze/url/batch",
            headers=viewer_headers,
            json={"urls": ["https://example.com"], "inspect_network": False},
        ).status_code
        == 403
    )

    # Mixed valid, duplicate, SSRF-blocked, and invalid URLs
    batch_resp = client.post(
        "/api/analyze/url/batch",
        headers=owner_headers,
        json={
            "urls": [
                "https://example.com/security",
                "https://example.com/security",
                "http://paypal.com.verify-account.tk/login/confirm",
                "http://169.254.169.254/latest/meta-data/",
                "ftp://unsupported-scheme.example/file",
            ],
            "inspect_network": False,
        },
    )
    assert batch_resp.status_code == 200
    body = batch_resp.json()
    assert body["total_submitted"] == 4  # deduplicated
    assert body["analyzed_count"] == 3
    assert len(body["errors"]) == 1
    assert body["malicious_count"] >= 1


def test_bulk_ioc_import_cross_module_lookup_and_tenant_isolation(
    client: TestClient,
) -> None:
    owner = _register(client, "intel-owner@sec.io", "IntelOwner")
    outsider = _register(client, "intel-outsider@sec.io", "IntelOutsider")
    headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}
    outsider_headers = {"Authorization": f"Bearer {outsider['tokens']['access_token']}"}

    # Seed cross-module sightings sharing domain verify-account.tk and IP 185.220.101.45
    assert (
        client.post(
            "/api/analyze/url",
            headers=headers,
            json={"url": "http://paypal.com.verify-account.tk/login", "inspect_network": False},
        ).status_code
        == 200
    )

    sample_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    import_resp = client.post(
        "/api/threats/import",
        headers=headers,
        json={
            "raw_lines": (
                "# comment line ignored\n"
                "185.220.101.45\n"
                "verify-account.tk\n"
                "https://evil-relay.tk/drop\n"
                "phish@mail-verify-portal.tk\n"
                f"{sample_sha256}\n"
                "not_a_valid_indicator!!\n"
            ),
            "default_category": "campaign_iocs",
            "default_severity": "high",
            "is_confirmed_malicious": True,
            "tags": ["qa-import", "campaign"],
            "run_correlation": True,
        },
    )
    assert import_resp.status_code == 201
    imp = import_resp.json()
    assert imp["imported_count"] == 5
    assert imp["skipped_count"] == 1
    imported_types = {ind["ioc_type"] for ind in imp["indicators"]}
    assert imported_types == {"ip", "domain", "url", "email", "sha256"}

    # Cross-module lookup returns matches across IOC, URL, and Incident
    lookup_resp = client.get("/api/threats/lookup?q=verify-account.tk", headers=headers)
    assert lookup_resp.status_code == 200
    lk = lookup_resp.json()
    assert lk["total_matches"] >= 2
    assert lk["matches_by_module"]["ioc"] >= 1
    assert lk["matches_by_module"]["url"] >= 1

    # Strict workspace isolation on lookup
    outsider_lookup = client.get(
        "/api/threats/lookup?q=verify-account.tk", headers=outsider_headers
    )
    assert outsider_lookup.status_code == 200
    assert outsider_lookup.json()["total_matches"] == 0


def test_incident_ioc_linking_workspace_pdf_and_ai_login_grounding(
    client: TestClient,
) -> None:
    owner = _register(client, "triage-owner@sec.io", "TriageOwner")
    outsider = _register(client, "triage-outsider@sec.io", "TriageOutsider")
    headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}
    outsider_headers = {"Authorization": f"Bearer {outsider['tokens']['access_token']}"}

    # Create an IOC and an Incident
    ioc_resp = client.post(
        "/api/threats",
        headers=headers,
        json={
            "ioc_type": "ip",
            "ioc_value": "185.220.101.45",
            "category": "brute_force",
            "severity": "critical",
            "confidence": 0.95,
            "is_confirmed_malicious": True,
            "tags": ["tor-exit"],
        },
    )
    assert ioc_resp.status_code == 201
    ioc_id = ioc_resp.json()["id"]

    inc_resp = client.post(
        "/api/incidents",
        headers=headers,
        json={
            "title": "Credential Stuffing Investigation",
            "description": "Investigating repeated authentication bursts across workspace accounts.",
            "severity": "high",
            "risk_score": 82,
            "recommendations": ["Block abusive IP ranges."],
        },
    )
    assert inc_resp.status_code == 201
    inc_id = inc_resp.json()["id"]

    # Link IOC to incident
    linked_resp = client.post(
        f"/api/incidents/{inc_id}/iocs",
        headers=headers,
        json={"indicator_ids": [ioc_id], "link_reason": "Confirmed attacking source IP"},
    )
    assert linked_resp.status_code == 200
    assert len(linked_resp.json()["linked_iocs"]) == 1
    assert linked_resp.json()["linked_iocs"][0]["ioc_value"] == "185.220.101.45"

    # Cross-tenant linking blocked
    assert (
        client.post(
            f"/api/incidents/{inc_id}/iocs",
            headers=outsider_headers,
            json={"indicator_ids": [ioc_id]},
        ).status_code
        == 404
    )

    # Unlink IOC
    unlinked_resp = client.delete(f"/api/incidents/{inc_id}/iocs/{ioc_id}", headers=headers)
    assert unlinked_resp.status_code == 200
    assert len(unlinked_resp.json()["linked_iocs"]) == 0

    # Workspace executive posture PDF
    ws_pdf = client.get("/api/reports/workspace/pdf", headers=headers)
    assert ws_pdf.status_code == 200
    assert ws_pdf.headers["content-type"] == "application/pdf"
    assert ws_pdf.content.startswith(b"%PDF-")

    # Ingest anomalous login CSV and test AI Assistant login batch grounding
    anomalies_csv = (REPO_ROOT / "datasets" / "login_logs" / "sample_login_anomalies.csv").read_bytes()
    login_resp = client.post(
        "/api/analyze/login-logs",
        headers=headers,
        files={"file": ("anomalies.csv", anomalies_csv, "text/csv")},
    )
    assert login_resp.status_code == 200
    batch_id = login_resp.json()["batch"]["import_batch_id"]

    chat_login = client.post(
        "/api/assistant/chat",
        headers=headers,
        json={
            "message": "Explain the login anomalies and what I should block first",
            "context_type": "login",
            "context_id": batch_id,
        },
    )
    assert chat_login.status_code == 200
    chat_body = chat_login.json()
    assert chat_body["grounded_context_type"] == "login"
    assert chat_body["grounded_context_id"] == batch_id
    assert len(chat_body["citations"]) >= 2
    assert "185.220.101.45" in chat_body["reply"] or any(
        "185.220.101.45" in c["label"] or "185.220.101.45" in c["detail"]
        for c in chat_body["citations"]
    )
    assert len(chat_body["recommended_steps"]) >= 1


def test_dashboard_window_and_sorting_apis(client: TestClient) -> None:
    owner = _register(client, "sorting-owner@sec.io", "SortOwner")
    headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}

    # Dashboard activity trend window supports 7, 14, and 30 days
    ov7 = client.get("/api/dashboard/overview?days=7", headers=headers)
    assert ov7.status_code == 200
    assert len(ov7.json()["activity_trend"]) == 7

    ov30 = client.get("/api/dashboard/overview?days=30", headers=headers)
    assert ov30.status_code == 200
    assert len(ov30.json()["activity_trend"]) == 30

    # Create low & critical IOCs and verify semantic severity sorting
    for val, sev in [("low-host.example", "low"), ("crit-host.example", "critical")]:
        resp = client.post(
            "/api/threats",
            headers=headers,
            json={
                "ioc_type": "domain",
                "ioc_value": val,
                "category": "sorting_test",
                "severity": sev,
                "confidence": 0.85,
                "is_confirmed_malicious": sev == "critical",
                "tags": ["test"],
            },
        )
        assert resp.status_code == 201

    desc_iocs = client.get("/api/threats?sort_by=severity&sort_dir=desc", headers=headers)
    assert desc_iocs.status_code == 200
    assert desc_iocs.json()["items"][0]["severity"] == "critical"

    asc_iocs = client.get("/api/threats?sort_by=severity&sort_dir=asc", headers=headers)
    assert asc_iocs.status_code == 200
    assert asc_iocs.json()["items"][0]["severity"] == "low"

    # Create incidents and verify search + risk_score sorting
    for title, risk in [("Low Risk Probe", 22), ("Critical Phishing Wave", 94)]:
        resp = client.post(
            "/api/incidents",
            headers=headers,
            json={
                "title": title,
                "description": "Testing incident search and risk score ordering.",
                "severity": "high" if risk > 50 else "low",
                "risk_score": risk,
            },
        )
        assert resp.status_code == 201

    inc_search = client.get("/api/incidents?q=Phishing", headers=headers)
    assert inc_search.status_code == 200
    assert len(inc_search.json()["items"]) == 1
    assert inc_search.json()["items"][0]["title"] == "Critical Phishing Wave"

    inc_sorted = client.get("/api/incidents?sort_by=risk_score&sort_dir=desc", headers=headers)
    assert inc_sorted.status_code == 200
    assert inc_sorted.json()["items"][0]["risk_score"] == 94


def test_analysis_history_search_sort_and_notification_dismiss(client: TestClient) -> None:
    owner = _register(client, "history-owner@sec.io", "HistoryOwner")
    headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}

    # Create two URL scans with different risk profiles
    safe_url = client.post(
        "/api/analyze/url",
        headers=headers,
        json={"url": "https://docs.python.org/3/", "inspect_network": False},
    )
    risky_url = client.post(
        "/api/analyze/url",
        headers=headers,
        json={
            "url": "http://198.51.100.77/secure-login/verify-password",
            "inspect_network": False,
        },
    )
    assert safe_url.status_code == 200
    assert risky_url.status_code == 200

    # Search by query substring
    search_resp = client.get("/api/analyze/url/history?q=python.org", headers=headers)
    assert search_resp.status_code == 200
    assert len(search_resp.json()["items"]) == 1
    assert search_resp.json()["items"][0]["registered_domain"] == "python.org"

    # Sort by risk_score descending
    sorted_resp = client.get(
        "/api/analyze/url/history?sort_by=risk_score&sort_dir=desc", headers=headers
    )
    assert sorted_resp.status_code == 200
    items = sorted_resp.json()["items"]
    assert len(items) == 2
    assert items[0]["risk_score"] >= items[1]["risk_score"]

    # Create a file scan and search by filename
    file_resp = client.post(
        "/api/analyze/file",
        headers=headers,
        files={"file": ("quarterly-audit.txt", b"clean diagnostic text", "text/plain")},
    )
    assert file_resp.status_code == 200
    file_hist = client.get("/api/analyze/file/history?q=quarterly-audit", headers=headers)
    assert file_hist.status_code == 200
    assert len(file_hist.json()["items"]) == 1

    # Trigger correlation to generate a notification, then dismiss it
    client.post("/api/threats/correlate", headers=headers)
    notifs = client.get("/api/notifications", headers=headers)
    assert notifs.status_code == 200
    if notifs.json()["items"]:
        notif_id = notifs.json()["items"][0]["id"]
        dismiss_resp = client.delete(f"/api/notifications/{notif_id}", headers=headers)
        assert dismiss_resp.status_code == 200
        assert (
            client.delete(f"/api/notifications/{notif_id}", headers=headers).status_code == 404
        )
