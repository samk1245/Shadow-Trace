"""Comprehensive tests for ShadowTrace production upgrades:
- Email history search bugfix (sender_display_name / reply_to_email / subject)
- User profile & personalized preferences + customizable dashboard widget persistence
- Unified activity monitoring feed + CSV/JSON/PDF export + tenant & RBAC isolation
- Recently accessed records upsert & clearing
- Global workspace search + persisted search history + admin audit boundary
- Enhanced dashboard analytics (engagement, event distribution, custom date range, CSV/PDF export)
- Runtime system health metrics & RBAC-gated API error telemetry
- Audit log actor/resource/date filtering & PDF export
- Notifications filtering, clear-read, and live SSE stream
"""

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient


def _register(client: TestClient, email: str, name: str) -> dict:
    resp = client.post(
        "/api/auth/register",
        json={
            "email": email,
            "full_name": name,
            "password": "ShadowTrace#2026",
            "account_type": "business",
            "workspace_name": f"{name} SecOps",
        },
    )
    assert resp.status_code == 201
    return resp.json()


def _invite_and_switch(
    client: TestClient,
    owner_headers: dict[str, str],
    workspace_id: str,
    member_email: str,
    member_token: str,
    role: str,
) -> dict[str, str]:
    add = client.post(
        "/api/settings/members",
        headers=owner_headers,
        json={"email": member_email, "role": role},
    )
    assert add.status_code == 201
    sw = client.post(
        "/api/auth/switch-workspace",
        headers={"Authorization": f"Bearer {member_token}"},
        json={"workspace_id": workspace_id},
    )
    assert sw.status_code == 200
    return {"Authorization": f"Bearer {sw.json()['tokens']['access_token']}"}


def test_email_history_search_bugfix_and_sorting(client: TestClient) -> None:
    owner = _register(client, "email-search@sec.io", "EmailSearchOwner")
    headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}

    phish_raw = (
        'From: "PayPal Billing" <alerts@verify-paypal-portal.tk>\n'
        "Reply-To: collector@evil-reply.xyz\n"
        "Subject: URGENT Account Verification Required\n"
        "Authentication-Results: mx.test; spf=fail; dkim=fail; dmarc=fail\n\n"
        "Verify immediately at http://paypal.com.verify-paypal-portal.tk/login"
    )
    benign_raw = (
        'From: "GitHub Security" <noreply@github.com>\n'
        "Subject: Weekly Dependabot digest\n"
        "Authentication-Results: mx.test; spf=pass; dkim=pass; dmarc=pass\n\n"
        "Everything looks clean."
    )

    assert (
        client.post(
            "/api/analyze/email",
            headers=headers,
            json={"raw_email": phish_raw, "source_type": "paste"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/analyze/email",
            headers=headers,
            json={"raw_email": benign_raw, "source_type": "paste"},
        ).status_code
        == 200
    )

    # Previously raised 500 AttributeError on EmailAnalysis.sender_domain
    by_sender = client.get("/api/analyze/email/history?q=verify-paypal-portal.tk", headers=headers)
    assert by_sender.status_code == 200
    assert len(by_sender.json()["items"]) == 1

    by_reply_to = client.get("/api/analyze/email/history?q=evil-reply.xyz", headers=headers)
    assert by_reply_to.status_code == 200
    assert len(by_reply_to.json()["items"]) == 1

    by_display = client.get("/api/analyze/email/history?q=GitHub", headers=headers)
    assert by_display.status_code == 200
    assert len(by_display.json()["items"]) == 1

    sorted_risk = client.get(
        "/api/analyze/email/history?sort_by=risk_score&sort_dir=desc", headers=headers
    )
    assert sorted_risk.status_code == 200
    items = sorted_risk.json()["items"]
    assert len(items) == 2
    assert items[0]["risk_score"] >= items[1]["risk_score"]


def test_user_preferences_profile_and_widget_persistence(client: TestClient) -> None:
    owner = _register(client, "prefs-owner@sec.io", "PrefsOwner")
    headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}

    initial = client.get("/api/auth/preferences", headers=headers)
    assert initial.status_code == 200
    prefs = initial.json()
    assert prefs["theme"] == "dark"
    assert prefs["default_dashboard_days"] == 14
    assert len(prefs["dashboard_widgets"]) == 6

    # Update profile including job_title and timezone
    prof = client.patch(
        "/api/auth/me",
        headers=headers,
        json={
            "full_name": "Prefs Lead",
            "job_title": "Principal Security Engineer",
            "timezone": "America/New_York",
        },
    )
    assert prof.status_code == 200
    assert prof.json()["user"]["full_name"] == "Prefs Lead"

    # Persist custom dashboard layout and alert preferences
    reordered = list(reversed(prefs["dashboard_widgets"]))
    reordered[0]["enabled"] = False
    updated = client.patch(
        "/api/auth/preferences",
        headers=headers,
        json={
            "theme": "light",
            "default_dashboard_days": 30,
            "live_telemetry_enabled": False,
            "notify_min_severity": "high",
            "compact_tables": True,
            "dashboard_widgets": reordered,
        },
    )
    assert updated.status_code == 200
    body = updated.json()
    assert body["theme"] == "light"
    assert body["job_title"] == "Principal Security Engineer"
    assert body["timezone"] == "America/New_York"
    assert body["default_dashboard_days"] == 30
    assert body["live_telemetry_enabled"] is False
    assert body["notify_min_severity"] == "high"
    assert body["compact_tables"] is True
    assert body["dashboard_widgets"][0]["id"] == reordered[0]["id"]
    assert body["dashboard_widgets"][0]["enabled"] is False

    # Audit log recorded preferences update
    audits = client.get("/api/settings/audit-logs?action=auth.preferences_updated", headers=headers)
    assert audits.status_code == 200
    assert audits.json()["pagination"]["total_items"] >= 1


def test_unified_activity_monitoring_recent_records_and_exports(client: TestClient) -> None:
    owner = _register(client, "activity-owner@sec.io", "ActivityOwner")
    analyst = _register(client, "activity-analyst@sec.io", "ActivityAnalyst")
    outsider = _register(client, "activity-outsider@sec.io", "ActivityOutsider")

    owner_headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}
    outsider_headers = {"Authorization": f"Bearer {outsider['tokens']['access_token']}"}
    analyst_headers = _invite_and_switch(
        client,
        owner_headers,
        owner["active_workspace"]["id"],
        "activity-analyst@sec.io",
        analyst["tokens"]["access_token"],
        "analyst",
    )

    # Seed URL scan, File scan, and Incident
    url_res = client.post(
        "/api/analyze/url",
        headers=owner_headers,
        json={"url": "http://paypal.com.verify-account.tk/login", "inspect_network": False},
    )
    assert url_res.status_code == 200
    url_id = url_res.json()["id"]

    file_res = client.post(
        "/api/analyze/file",
        headers=owner_headers,
        files={"file": ("diagnostic-note.txt", b"safe content", "text/plain")},
    )
    assert file_res.status_code == 200

    formula_inc = client.post(
        "/api/incidents",
        headers=owner_headers,
        json={
            "title": "=CMD|' /C calc'!A0 Phishing Formula Test",
            "description": "Verifying formula neutralization in activity CSV exports.",
            "severity": "medium",
            "risk_score": 55,
        },
    )
    assert formula_inc.status_code == 201

    # Unified activity feed for owner includes url, file, and audit events
    feed = client.get("/api/activity?page=1&page_size=50", headers=owner_headers)
    assert feed.status_code == 200
    fbody = feed.json()
    assert fbody["pagination"]["total_items"] >= 3
    types_seen = {item["entity_type"] for item in fbody["items"]}
    assert "url" in types_seen
    assert "file" in types_seen
    assert "audit" in types_seen

    # Analyst cannot see audit entries in unified activity feed
    analyst_feed = client.get("/api/activity?page=1&page_size=50", headers=analyst_headers)
    assert analyst_feed.status_code == 200
    assert all(item["entity_type"] != "audit" for item in analyst_feed.json()["items"])

    # Outsider sees none of owner's workspace URL scans
    outsider_feed = client.get("/api/activity?q=verify-account.tk", headers=outsider_headers)
    assert outsider_feed.status_code == 200
    assert outsider_feed.json()["pagination"]["total_items"] == 0

    # Activity CSV export neutralizes leading '=' formulas and PDF starts with %PDF-
    csv_exp = client.get("/api/activity/export?format=csv", headers=owner_headers)
    assert csv_exp.status_code == 200
    assert "'=CMD|' /C calc'!A0 Phishing Formula Test" in csv_exp.text

    pdf_exp = client.get("/api/activity/export?format=pdf", headers=owner_headers)
    assert pdf_exp.status_code == 200
    assert pdf_exp.headers["content-type"] == "application/pdf"
    assert pdf_exp.content.startswith(b"%PDF-")

    # Recently Accessed Records upsert + dedup + clear
    r1 = client.post(
        "/api/activity/recent-records",
        headers=owner_headers,
        json={
            "entity_type": "url",
            "entity_id": url_id,
            "title": "http://paypal.com.verify-account.tk/login",
            "subtitle": "Domain verify-account.tk",
            "verdict_or_severity": "malicious",
        },
    )
    assert r1.status_code == 201
    # Re-posting same record updates in place without duplicating
    r2 = client.post(
        "/api/activity/recent-records",
        headers=owner_headers,
        json={
            "entity_type": "url",
            "entity_id": url_id,
            "title": "http://paypal.com.verify-account.tk/login",
            "subtitle": "Updated subtitle",
            "verdict_or_severity": "malicious",
        },
    )
    assert r2.status_code == 201
    listed = client.get("/api/activity/recent-records", headers=owner_headers)
    assert listed.status_code == 200
    assert len(listed.json()["items"]) == 1
    assert listed.json()["items"][0]["subtitle"] == "Updated subtitle"

    cleared = client.delete("/api/activity/recent-records", headers=owner_headers)
    assert cleared.status_code == 200
    assert len(client.get("/api/activity/recent-records", headers=owner_headers).json()["items"]) == 0


def test_global_search_history_and_rbac_boundaries(client: TestClient) -> None:
    owner = _register(client, "gsearch-owner@sec.io", "GSearchOwner")
    analyst = _register(client, "gsearch-analyst@sec.io", "GSearchAnalyst")
    owner_headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}
    analyst_headers = _invite_and_switch(
        client,
        owner_headers,
        owner["active_workspace"]["id"],
        "gsearch-analyst@sec.io",
        analyst["tokens"]["access_token"],
        "analyst",
    )

    assert (
        client.post(
            "/api/threats",
            headers=owner_headers,
            json={
                "ioc_type": "domain",
                "ioc_value": "c2-beacon-alpha.example",
                "category": "command_and_control",
                "severity": "critical",
                "confidence": 0.96,
                "is_confirmed_malicious": True,
                "tags": ["c2"],
            },
        ).status_code
        == 201
    )

    # Search with record_history=true
    res = client.get(
        "/api/search?q=c2-beacon-alpha&record_history=true",
        headers=owner_headers,
    )
    assert res.status_code == 200
    body = res.json()
    assert body["total_matches"] >= 1
    assert body["matches_by_module"]["ioc"] >= 1

    # Owner can search audit logs via global search; analyst cannot
    owner_audit_search = client.get("/api/search?q=ioc.created", headers=owner_headers)
    assert owner_audit_search.status_code == 200
    assert owner_audit_search.json()["matches_by_module"].get("audit", 0) >= 1

    analyst_audit_search = client.get("/api/search?q=ioc.created", headers=analyst_headers)
    assert analyst_audit_search.status_code == 200
    assert "audit" not in analyst_audit_search.json()["matches_by_module"]

    # Search history persisted and removable
    hist = client.get("/api/search/history", headers=owner_headers)
    assert hist.status_code == 200
    entries = hist.json()["items"]
    assert len(entries) == 1
    assert entries[0]["query"] == "c2-beacon-alpha"

    del_one = client.delete(f"/api/search/history/{entries[0]['id']}", headers=owner_headers)
    assert del_one.status_code == 200
    assert len(client.get("/api/search/history", headers=owner_headers).json()["items"]) == 0


def test_dashboard_analytics_engagement_custom_range_and_exports(client: TestClient) -> None:
    owner = _register(client, "analytics-owner@sec.io", "AnalyticsOwner")
    headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}

    assert (
        client.post(
            "/api/analyze/url",
            headers=headers,
            json={"url": "https://example.org/docs", "inspect_network": False},
        ).status_code
        == 200
    )

    today = datetime.now(UTC).date()
    week_ago = today - timedelta(days=6)
    ov = client.get(
        f"/api/dashboard/overview?date_from={week_ago.isoformat()}&date_to={today.isoformat()}",
        headers=headers,
    )
    assert ov.status_code == 200
    data = ov.json()
    assert len(data["activity_trend"]) == 7
    assert data["engagement_metrics"]["total_scans_in_window"] == 1
    assert data["engagement_metrics"]["active_operators_in_window"] == 1
    assert data["engagement_metrics"]["scans_per_operator"][0]["email"] == "analytics-owner@sec.io"
    assert any(d["category"] == "url" and d["count"] == 1 for d in data["event_distribution"])

    # Invalid inverted date range rejected
    bad_range = client.get(
        f"/api/dashboard/overview?date_from={today.isoformat()}&date_to={week_ago.isoformat()}",
        headers=headers,
    )
    assert bad_range.status_code == 400

    # CSV and PDF analytics exports
    csv_resp = client.get("/api/dashboard/export?format=csv&days=7", headers=headers)
    assert csv_resp.status_code == 200
    assert "EventDistribution" in csv_resp.text
    assert "OperatorEngagement" in csv_resp.text

    pdf_resp = client.get("/api/dashboard/export?format=pdf&days=7", headers=headers)
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-")


def test_system_health_metrics_audit_pdf_and_notifications_sse(client: TestClient) -> None:
    owner = _register(client, "health-owner@sec.io", "HealthOwner")
    analyst = _register(client, "health-analyst@sec.io", "HealthAnalyst")
    owner_headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}
    analyst_headers = _invite_and_switch(
        client,
        owner_headers,
        owner["active_workspace"]["id"],
        "health-analyst@sec.io",
        analyst["tokens"]["access_token"],
        "analyst",
    )

    # Trigger a deterministic 404 to populate runtime error ring-buffer
    assert (
        client.get(
            "/api/incidents/00000000-0000-0000-0000-000000000000",
            headers=owner_headers,
        ).status_code
        == 404
    )

    owner_metrics = client.get("/api/system/health-metrics", headers=owner_headers)
    assert owner_metrics.status_code == 200
    om = owner_metrics.json()
    assert om["database"]["status"] == "healthy"
    assert om["database"]["latency_ms"] >= 0
    assert om["telemetry"]["total_requests"] >= 1
    assert om["telemetry"]["recent_errors_accessible"] is True
    assert any(err["status_code"] == 404 for err in om["telemetry"]["recent_errors"])

    # Analyst cannot read detailed API error buffer
    analyst_metrics = client.get("/api/system/health-metrics", headers=analyst_headers)
    assert analyst_metrics.status_code == 200
    am = analyst_metrics.json()
    assert am["telemetry"]["recent_errors_accessible"] is False
    assert am["telemetry"]["recent_errors"] == []

    # Audit log actor/resource filters and PDF export
    audit_filtered = client.get(
        "/api/settings/audit-logs?actor=health-owner&resource_type=workspace_member",
        headers=owner_headers,
    )
    assert audit_filtered.status_code == 200
    assert audit_filtered.json()["pagination"]["total_items"] >= 1

    audit_pdf = client.get("/api/settings/audit-logs/export?format=pdf", headers=owner_headers)
    assert audit_pdf.status_code == 200
    assert audit_pdf.headers["content-type"] == "application/pdf"
    assert audit_pdf.content.startswith(b"%PDF-")

    assert (
        client.get("/api/settings/audit-logs/export?format=pdf", headers=analyst_headers).status_code
        == 403
    )

    # Threat export respects source filter
    assert (
        client.post(
            "/api/threats",
            headers=owner_headers,
            json={
                "ioc_type": "ip",
                "ioc_value": "198.51.100.42",
                "category": "scanner",
                "severity": "medium",
                "confidence": 0.8,
                "is_confirmed_malicious": False,
                "tags": ["manual"],
            },
        ).status_code
        == 201
    )
    exp_manual = client.get("/api/threats/export?format=json&source=manual_ioc", headers=owner_headers)
    assert exp_manual.status_code == 200
    assert exp_manual.json()["count"] == 1
    exp_ml = client.get("/api/threats/export?format=json&source=ml_prediction", headers=owner_headers)
    assert exp_ml.status_code == 200
    assert exp_ml.json()["count"] == 0

    # Notifications live SSE stream returns proper event-stream frame cleanly with max_events=1
    sse = client.get(
        "/api/notifications/stream?max_events=1&poll_interval_seconds=0.5",
        headers=owner_headers,
    )
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers["content-type"]
    assert "event: notifications" in sse.text

    # Clear read notifications endpoint works cleanly
    clear_resp = client.delete("/api/notifications/read", headers=owner_headers)
    assert clear_resp.status_code == 200
