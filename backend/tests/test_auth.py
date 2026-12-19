"""Integration tests for Argon2id auth, JWT refresh rotation, and session revocation."""

import asyncio

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.models.auth import User
from app.models.governance import AuditLog


def _register(
    client: TestClient,
    *,
    email: str = "alex@example.com",
    full_name: str = "Alex Mercer",
    password: str = "ShadowTrace#2026",
    account_type: str = "individual",
    workspace_name: str | None = None,
):
    payload: dict[str, object] = {
        "email": email,
        "full_name": full_name,
        "password": password,
        "account_type": account_type,
    }
    if workspace_name is not None:
        payload["workspace_name"] = workspace_name
    return client.post("/api/auth/register", json=payload)


def test_register_hashes_password_with_argon2id_and_creates_owner_workspace(
    client: TestClient,
) -> None:
    resp = _register(
        client,
        email="Alex.Owner@Example.com",
        account_type="business",
        workspace_name="Mercer SecOps",
    )
    assert resp.status_code == 201
    body = resp.json()

    assert body["user"]["email"] == "alex.owner@example.com"
    assert body["active_workspace"]["name"] == "Mercer SecOps"
    assert body["active_workspace"]["account_type"] == "business"
    assert body["active_role"] == "owner"
    assert body["tokens"]["token_type"] == "bearer"
    assert body["tokens"]["access_token"]
    assert body["tokens"]["refresh_token"]

    async def _check_db() -> tuple[str, int]:
        async with client.app.state.session_factory() as db:
            user = await db.scalar(select(User).where(User.email == "alex.owner@example.com"))
            audit_count = len(
                (
                    await db.scalars(
                        select(AuditLog).where(AuditLog.action == "auth.register")
                    )
                ).all()
            )
            return user.password_hash, audit_count

    pw_hash, audit_count = asyncio.run(_check_db())
    assert pw_hash.startswith("$argon2id$")
    assert audit_count == 1


def test_register_rejects_weak_password_and_duplicate_email(client: TestClient) -> None:
    weak = _register(client, email="weak@example.com", password="password")
    assert weak.status_code == 422 or weak.status_code == 400

    weak_complexity = _register(client, email="weak2@example.com", password="alllowercaseletters")
    assert weak_complexity.status_code == 400

    first = _register(client, email="dup@example.com")
    assert first.status_code == 201
    second = _register(client, email="DUP@example.com")
    assert second.status_code == 409
    assert second.json()["error"]["code"] == "resource_conflict"


def test_login_and_failed_login_audit(client: TestClient) -> None:
    _register(client, email="analyst@example.com", password="StrongPassword!99")

    bad_pw = client.post(
        "/api/auth/login",
        json={"email": "analyst@example.com", "password": "WrongPassword!99"},
    )
    assert bad_pw.status_code == 401

    good = client.post(
        "/api/auth/login",
        json={"email": "ANALYST@example.com", "password": "StrongPassword!99"},
    )
    assert good.status_code == 200
    tokens = good.json()["tokens"]

    me = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert me.status_code == 200
    assert me.json()["user"]["email"] == "analyst@example.com"

    async def _check_failed_audit() -> int:
        async with client.app.state.session_factory() as db:
            rows = (
                await db.scalars(
                    select(AuditLog).where(AuditLog.action == "auth.login.failed")
                )
            ).all()
            return len(rows)

    assert asyncio.run(_check_failed_audit()) == 1


def test_refresh_rotation_and_replay_detection_revokes_session(client: TestClient) -> None:
    reg = _register(client, email="rotate@example.com")
    initial_tokens = reg.json()["tokens"]

    refreshed = client.post(
        "/api/auth/refresh",
        json={"refresh_token": initial_tokens["refresh_token"]},
    )
    assert refreshed.status_code == 200
    rotated_tokens = refreshed.json()["tokens"]
    assert rotated_tokens["refresh_token"] != initial_tokens["refresh_token"]

    # Replaying the previously rotated refresh token must fail AND revoke the session!
    replay = client.post(
        "/api/auth/refresh",
        json={"refresh_token": initial_tokens["refresh_token"]},
    )
    assert replay.status_code == 401
    assert "reuse detected" in replay.json()["error"]["message"].lower()

    # The compromised session's newer access token is now immediately rejected too.
    me_after_compromise = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {rotated_tokens['access_token']}"},
    )
    assert me_after_compromise.status_code == 401


def test_session_management_logout_and_password_change(client: TestClient) -> None:
    reg = _register(client, email="sessions@example.com", password="InitialPassword#1")
    token1 = reg.json()["tokens"]["access_token"]

    login2 = client.post(
        "/api/auth/login",
        json={"email": "sessions@example.com", "password": "InitialPassword#1"},
        headers={"User-Agent": "Mozilla/5.0 Chrome/131.0 Windows NT 10.0"},
    )
    assert login2.status_code == 200
    token2 = login2.json()["tokens"]["access_token"]

    sessions_resp = client.get(
        "/api/auth/sessions",
        headers={"Authorization": f"Bearer {token2}"},
    )
    assert sessions_resp.status_code == 200
    sessions = sessions_resp.json()["sessions"]
    assert len(sessions) == 2
    current_sessions = [s for s in sessions if s["is_current"]]
    other_sessions = [s for s in sessions if not s["is_current"]]
    assert len(current_sessions) == 1
    assert len(other_sessions) == 1
    assert current_sessions[0]["device_label"] == "Chrome on Windows"

    # Change password using session 2 -> revokes session 1, keeps session 2 alive.
    change_resp = client.post(
        "/api/auth/change-password",
        headers={"Authorization": f"Bearer {token2}"},
        json={
            "current_password": "InitialPassword#1",
            "new_password": "RotatedPassword#2",
        },
    )
    assert change_resp.status_code == 200

    assert (
        client.get("/api/auth/me", headers={"Authorization": f"Bearer {token1}"}).status_code
        == 401
    )
    assert (
        client.get("/api/auth/me", headers={"Authorization": f"Bearer {token2}"}).status_code
        == 200
    )

    # Sign out session 2.
    logout_resp = client.post(
        "/api/auth/logout",
        headers={"Authorization": f"Bearer {token2}"},
    )
    assert logout_resp.status_code == 200
    assert (
        client.get("/api/auth/me", headers={"Authorization": f"Bearer {token2}"}).status_code
        == 401
    )


def test_update_profile_and_validation(client: TestClient) -> None:
    register_resp = client.post(
        "/api/auth/register",
        json={
            "email": "profile@example.com",
            "full_name": "Initial Name",
            "password": "StrongPassword#42",
            "account_type": "individual",
        },
    )
    assert register_resp.status_code == 201
    token = register_resp.json()["tokens"]["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Rejects whitespace-only names.
    bad_resp = client.patch("/api/auth/me", headers=headers, json={"full_name": "   "})
    assert bad_resp.status_code == 400

    # Updates and persists display name.
    ok_resp = client.patch("/api/auth/me", headers=headers, json={"full_name": "Updated Operator"})
    assert ok_resp.status_code == 200
    assert ok_resp.json()["user"]["full_name"] == "Updated Operator"

    me_resp = client.get("/api/auth/me", headers=headers)
    assert me_resp.status_code == 200
    assert me_resp.json()["user"]["full_name"] == "Updated Operator"
