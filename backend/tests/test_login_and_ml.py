"""Integration tests for Phase 5 Login Anomaly Detection and Phase 6 ML Integration."""

from pathlib import Path

from fastapi.testclient import TestClient

from app.services.ml_inference import predict_url_phishing
from app.services.url_features import normalize_and_parse_url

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


def test_ml_models_telemetry_endpoint_and_url_inference(client: TestClient) -> None:
    resp = client.get("/api/system/ml-models")
    assert resp.status_code == 200
    body = resp.json()
    assert body["url_classifier"]["status"] == "active"
    assert body["url_classifier"]["metrics"]["model_version"] == "url-xgb-v1.0.0"
    assert body["url_classifier"]["metrics"]["precision"] >= 0.9
    assert body["login_anomaly_detector"]["status"] == "active"
    assert body["login_anomaly_detector"]["metrics"]["model_version"] == "login-iforest-v1.0.0"

    benign_ctx = normalize_and_parse_url("https://docs.python.org/3/library/index.html")
    phish_ctx = normalize_and_parse_url("http://paypal.com.verify-account.tk/login/password")
    benign_pred = predict_url_phishing(benign_ctx.features)
    phish_pred = predict_url_phishing(phish_ctx.features)
    assert benign_pred.available is True and benign_pred.probability is not None
    assert phish_pred.available is True and phish_pred.probability is not None
    assert phish_pred.probability > benign_pred.probability


def test_login_csv_validation_rejects_malformed_inputs(client: TestClient) -> None:
    owner = _register(client, "owner@loginsec.io", "LoginOwner")
    headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}

    # Missing required columns
    missing_col = client.post(
        "/api/analyze/login-logs",
        headers=headers,
        files={"file": ("bad.csv", b"timestamp,username\n2026-12-05T10:00:00Z,alice\n", "text/csv")},
    )
    assert missing_col.status_code == 400

    # Invalid IP address
    bad_ip = client.post(
        "/api/analyze/login-logs",
        headers=headers,
        files={
            "file": (
                "badip.csv",
                b"timestamp,username,source_ip,status\n2026-12-05T10:00:00Z,alice,999.999.1.1,success\n",
                "text/csv",
            )
        },
    )
    assert bad_ip.status_code == 400

    # Non-CSV extension
    bad_ext = client.post(
        "/api/analyze/login-logs",
        headers=headers,
        files={"file": ("logs.exe", b"MZ\x90\x00", "application/octet-stream")},
    )
    assert bad_ext.status_code == 400


def test_login_anomaly_detection_baseline_vs_attack_csv_and_isolation(
    client: TestClient,
) -> None:
    owner = _register(client, "owner@authwatch.io", "AuthOwner")
    viewer = _register(client, "viewer@authwatch.io", "AuthViewer")
    outsider = _register(client, "outsider@authwatch.io", "AuthOutsider")

    owner_headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}
    ws_id = owner["active_workspace"]["id"]
    assert (
        client.post(
            "/api/settings/members",
            headers=owner_headers,
            json={"email": "viewer@authwatch.io", "role": "viewer"},
        ).status_code
        == 201
    )
    switched = client.post(
        "/api/auth/switch-workspace",
        headers={"Authorization": f"Bearer {viewer['tokens']['access_token']}"},
        json={"workspace_id": ws_id},
    )
    viewer_headers = {"Authorization": f"Bearer {switched.json()['tokens']['access_token']}"}
    outsider_headers = {"Authorization": f"Bearer {outsider['tokens']['access_token']}"}

    baseline_csv = (REPO_ROOT / "datasets" / "login_logs" / "sample_login_baseline.csv").read_bytes()
    anomalies_csv = (REPO_ROOT / "datasets" / "login_logs" / "sample_login_anomalies.csv").read_bytes()

    # Viewer forbidden from uploading logs
    assert (
        client.post(
            "/api/analyze/login-logs",
            headers=viewer_headers,
            files={"file": ("baseline.csv", baseline_csv, "text/csv")},
        ).status_code
        == 403
    )

    # Baseline CSV should produce zero anomalies
    base_resp = client.post(
        "/api/analyze/login-logs",
        headers=owner_headers,
        files={"file": ("sample_login_baseline.csv", baseline_csv, "text/csv")},
    )
    assert base_resp.status_code == 200
    base_body = base_resp.json()
    assert base_body["batch"]["total_events"] == 8
    assert base_body["batch"]["anomalous_events"] == 0
    assert base_body["batch"]["model_version"] == "login-iforest-v1.0.0"

    # Anomalous CSV should catch brute-force, credential stuffing, and impossible travel
    anom_resp = client.post(
        "/api/analyze/login-logs",
        headers=owner_headers,
        files={"file": ("sample_login_anomalies.csv", anomalies_csv, "text/csv")},
    )
    assert anom_resp.status_code == 200
    anom_body = anom_resp.json()
    assert anom_body["batch"]["total_events"] == 21
    assert anom_body["batch"]["anomalous_events"] >= 8
    flagged_ips = {ev["source_ip"] for ev in anom_body["events"] if ev["is_anomalous"]}
    assert "185.220.101.45" in flagged_ips
    assert "91.132.147.88" in flagged_ips
    assert "45.155.205.90" in flagged_ips

    # Viewer can inspect batches & filtered events
    batches = client.get("/api/analyze/login-logs/batches", headers=viewer_headers)
    assert batches.status_code == 200
    assert len(batches.json()["batches"]) == 2

    batch_id = anom_body["batch"]["import_batch_id"]
    batch_detail = client.get(f"/api/analyze/login-logs/batches/{batch_id}", headers=viewer_headers)
    assert batch_detail.status_code == 200
    assert batch_detail.json()["batch"]["anomalous_events"] >= 8

    events_only = client.get(
        f"/api/analyze/login-logs/events?batch_id={batch_id}&anomalous_only=true",
        headers=viewer_headers,
    )
    assert events_only.status_code == 200
    assert all(ev["is_anomalous"] for ev in events_only.json()["items"])

    # Cross-workspace isolation
    assert (
        client.get(f"/api/analyze/login-logs/batches/{batch_id}", headers=outsider_headers).status_code
        == 404
    )
