"""Integration tests for multi-tenant workspace isolation, RBAC, and audit logs."""

from fastapi.testclient import TestClient


def _register_user(
    client: TestClient,
    email: str,
    full_name: str,
    workspace_name: str | None = None,
) -> dict:
    resp = client.post(
        "/api/auth/register",
        json={
            "email": email,
            "full_name": full_name,
            "password": "ShadowTrace#2026",
            "account_type": "business",
            "workspace_name": workspace_name or f"{full_name} Workspace",
        },
    )
    assert resp.status_code == 201
    return resp.json()


def test_rbac_hierarchy_and_audit_log_access(client: TestClient) -> None:
    owner_auth = _register_user(client, "owner@acme.sec", "Olivia Owner", "Acme SecOps")
    admin_auth = _register_user(client, "admin@acme.sec", "Adam Admin", "Adam Personal")
    analyst_auth = _register_user(client, "analyst@acme.sec", "Ana Analyst", "Ana Personal")
    viewer_auth = _register_user(client, "viewer@acme.sec", "Vic Viewer", "Vic Personal")

    owner_headers = {"Authorization": f"Bearer {owner_auth['tokens']['access_token']}"}
    acme_id = owner_auth["active_workspace"]["id"]

    # Owner invites admin, analyst, and viewer into Acme SecOps.
    for email, role in [
        ("admin@acme.sec", "admin"),
        ("analyst@acme.sec", "analyst"),
        ("viewer@acme.sec", "viewer"),
    ]:
        add_resp = client.post(
            "/api/settings/members",
            headers=owner_headers,
            json={"email": email, "role": role},
        )
        assert add_resp.status_code == 201
        assert add_resp.json()["role"] == role

    # Switch each invited user's session to Acme SecOps.
    admin_acme = client.post(
        "/api/auth/switch-workspace",
        headers={"Authorization": f"Bearer {admin_auth['tokens']['access_token']}"},
        json={"workspace_id": acme_id},
    )
    analyst_acme = client.post(
        "/api/auth/switch-workspace",
        headers={"Authorization": f"Bearer {analyst_auth['tokens']['access_token']}"},
        json={"workspace_id": acme_id},
    )
    viewer_acme = client.post(
        "/api/auth/switch-workspace",
        headers={"Authorization": f"Bearer {viewer_auth['tokens']['access_token']}"},
        json={"workspace_id": acme_id},
    )
    assert admin_acme.status_code == 200
    assert analyst_acme.status_code == 200
    assert viewer_acme.status_code == 200

    admin_headers = {"Authorization": f"Bearer {admin_acme.json()['tokens']['access_token']}"}
    analyst_headers = {"Authorization": f"Bearer {analyst_acme.json()['tokens']['access_token']}"}
    viewer_headers = {"Authorization": f"Bearer {viewer_acme.json()['tokens']['access_token']}"}

    # Viewer and analyst can inspect settings & roster, but are denied audit logs and mutations.
    assert client.get("/api/settings", headers=viewer_headers).status_code == 200
    assert client.get("/api/settings/members", headers=analyst_headers).status_code == 200
    assert client.get("/api/settings/audit-logs", headers=analyst_headers).status_code == 403
    assert client.get("/api/settings/audit-logs", headers=viewer_headers).status_code == 403
    assert (
        client.patch(
            "/api/settings/workspace",
            headers=analyst_headers,
            json={"name": "Unauthorized Rename"},
        ).status_code
        == 403
    )

    # Admin can rename workspace and read audit logs (which include the denied RBAC attempts).
    rename = client.patch(
        "/api/settings/workspace",
        headers=admin_headers,
        json={"name": "Acme Threat Ops"},
    )
    assert rename.status_code == 200
    assert rename.json()["name"] == "Acme Threat Ops"

    # Admin cannot change account_type (owner-only) or invite another admin.
    assert (
        client.patch(
            "/api/settings/workspace",
            headers=admin_headers,
            json={"account_type": "individual"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/settings/members",
            headers=admin_headers,
            json={"email": "outsider@acme.sec", "role": "admin"},
        ).status_code
        == 403
    )

    # Audit logs record successes and denied RBAC events scoped to Acme workspace.
    audits = client.get("/api/settings/audit-logs?page=1&page_size=50", headers=admin_headers)
    assert audits.status_code == 200
    audit_body = audits.json()
    actions = {item["action"] for item in audit_body["items"]}
    assert "workspace.member_added" in actions
    assert "workspace.updated" in actions
    assert "rbac.access_denied" in actions

    # Owner cannot demote or remove themselves when they are the sole remaining owner.
    members = client.get("/api/settings/members", headers=owner_headers).json()
    owner_member_id = next(m["id"] for m in members if m["role"] == "owner")
    assert (
        client.patch(
            f"/api/settings/members/{owner_member_id}",
            headers=owner_headers,
            json={"role": "admin"},
        ).status_code
        == 400
    )
    assert (
        client.delete(
            f"/api/settings/members/{owner_member_id}",
            headers=owner_headers,
        ).status_code
        == 400
    )

    # Owner promotes analyst to admin and removes viewer cleanly.
    analyst_member_id = next(m["id"] for m in members if m["email"] == "analyst@acme.sec")
    viewer_member_id = next(m["id"] for m in members if m["email"] == "viewer@acme.sec")
    promote = client.patch(
        f"/api/settings/members/{analyst_member_id}",
        headers=owner_headers,
        json={"role": "admin"},
    )
    assert promote.status_code == 200
    assert promote.json()["role"] == "admin"

    remove = client.delete(
        f"/api/settings/members/{viewer_member_id}",
        headers=owner_headers,
    )
    assert remove.status_code == 200

    # Removed viewer can no longer access Acme SecOps.
    assert client.get("/api/settings", headers=viewer_headers).status_code == 403


def test_cross_workspace_isolation_blocks_outsider_header(client: TestClient) -> None:
    ws_a = _register_user(client, "alice@alpha.io", "Alice Alpha", "Alpha Workspace")
    ws_b = _register_user(client, "bob@beta.io", "Bob Beta", "Beta Workspace")

    bob_token = ws_b["tokens"]["access_token"]
    alpha_id = ws_a["active_workspace"]["id"]

    # Bob attempting to access Alpha via X-Workspace-ID header is denied.
    denied = client.get(
        "/api/settings",
        headers={
            "Authorization": f"Bearer {bob_token}",
            "X-Workspace-ID": alpha_id,
        },
    )
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "authorization_error"


def test_settings_never_exposes_raw_api_secrets(client: TestClient) -> None:
    auth = _register_user(client, "sec@example.com", "Sec Lead")
    settings_resp = client.get(
        "/api/settings",
        headers={"Authorization": f"Bearer {auth['tokens']['access_token']}"},
    )
    assert settings_resp.status_code == 200
    integrations = settings_resp.json()["integrations"]
    assert set(integrations.keys()) == {
        "virustotal_configured",
        "urlhaus_configured",
        "llm_configured",
        "redis_configured",
    }
    assert all(isinstance(v, bool) for v in integrations.values())


def test_audit_log_export_rbac_and_formats(client: TestClient) -> None:
    owner = _register_user(client, "audit-owner@acme.sec", "Audit Owner", "Audit Export WS")
    analyst = _register_user(client, "audit-analyst@acme.sec", "Audit Analyst", "Analyst WS")
    owner_headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}
    ws_id = owner["active_workspace"]["id"]

    add_resp = client.post(
        "/api/settings/members",
        headers=owner_headers,
        json={"email": "audit-analyst@acme.sec", "role": "analyst"},
    )
    assert add_resp.status_code == 201

    analyst_headers = {
        "Authorization": f"Bearer {analyst['tokens']['access_token']}",
        "X-Workspace-ID": ws_id,
    }
    assert (
        client.get("/api/settings/audit-logs/export?format=csv", headers=analyst_headers).status_code
        == 403
    )

    csv_resp = client.get("/api/settings/audit-logs/export?format=csv", headers=owner_headers)
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    assert "timestamp,actor_email,action,resource_type" in csv_resp.text

    json_resp = client.get("/api/settings/audit-logs/export?format=json", headers=owner_headers)
    assert json_resp.status_code == 200
    events = json_resp.json()
    assert isinstance(events, list)
    assert any(item["action"] == "audit_log.exported" for item in events)
