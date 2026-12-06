"""Unit and integration tests for Phase 3 URL Threat Analyzer & SSRF protections."""

import asyncio
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.services.network_safety import SsrfBlockedError, resolve_and_validate_target
from app.services.rdap import lookup_domain_age_rdap
from app.services.threat_intel import verify_url_threat_intel
from app.services.url_analyzer import inspect_redirect_chain
from app.services.url_features import normalize_and_parse_url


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


def test_lexical_parser_flags_brand_impersonation_userinfo_and_punycode() -> None:
    benign = normalize_and_parse_url("https://example.com/docs/security")
    assert benign.registered_domain == "example.com"
    assert benign.features.has_https is True
    assert benign.features.brand_impersonation_hits == []

    phish = normalize_and_parse_url(
        "http://user@paypal.com.verify-account.xn--p1ai.tk:8080/login/update.exe?cmd=verify"
    )
    assert phish.features.has_https is False
    assert phish.features.has_userinfo is True
    assert phish.features.has_punycode is True
    assert phish.features.has_suspicious_tld is True
    assert phish.features.has_non_standard_port is True
    assert phish.features.has_executable_extension is True
    assert "paypal" in phish.features.brand_impersonation_hits
    assert "login" in phish.features.phishing_keyword_hits


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://192.168.1.10/router",
        "http://[::1]:8000/api",
        "http://localhost/metrics",
        "http://2130706433/admin",
    ],
)
def test_ssrf_blocks_private_loopback_metadata_and_obfuscated_ips(blocked_url: str) -> None:
    with pytest.raises(SsrfBlockedError):
        asyncio.run(resolve_and_validate_target(blocked_url))


def test_redirect_chain_blocks_ssrf_mid_redirect(monkeypatch) -> None:
    async def fake_resolve(url: str):
        if "93.184.216.34" in url or "public-example.org" in url:
            from app.services.network_safety import ValidatedTarget

            return ValidatedTarget(url=url, hostname="public-example.org", port=443, resolved_ips=["93.184.216.34"])
        raise SsrfBlockedError("Cloud metadata IP blocked (169.254.169.254)")

    monkeypatch.setattr("app.services.url_analyzer.resolve_and_validate_target", fake_resolve)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            302,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
        )

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await inspect_redirect_chain(
                "https://public-example.org/promo",
                Settings(APP_ENV="test"),
                client=client,
            )

    hops, network_status, ssrf_reason = asyncio.run(_run())
    assert network_status == "blocked_ssrf"
    assert ssrf_reason and "169.254.169.254" in ssrf_reason
    assert len(hops) == 2
    assert hops[1].blocked_reason is not None


def test_rdap_and_external_intel_adapters_parse_and_degrade_cleanly(monkeypatch) -> None:
    async def fake_resolve(url: str):
        from app.services.network_safety import ValidatedTarget

        return ValidatedTarget(url=url, hostname="rdap.org", port=443, resolved_ips=["199.43.135.53"])

    monkeypatch.setattr("app.services.rdap.resolve_and_validate_target", fake_resolve)

    created = (datetime.now(UTC) - timedelta(days=5)).isoformat().replace("+00:00", "Z")

    def handler(request: httpx.Request) -> httpx.Response:
        if "rdap.org" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "events": [{"eventAction": "registration", "eventDate": created}],
                    "entities": [{"roles": ["registrar"], "handle": "EXAMPLE-REG"}],
                },
            )
        if "virustotal.com" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 4,
                                "suspicious": 1,
                                "harmless": 60,
                                "undetected": 5,
                            }
                        }
                    }
                },
            )
        if "urlhaus-api.abuse.ch" in str(request.url):
            return httpx.Response(200, json={"query_status": "no_results"})
        return httpx.Response(404)

    settings = Settings(
        APP_ENV="test",
        VIRUSTOTAL_API_KEY="vt-test-key",
        URLHAUS_AUTH_KEY="uh-test-key",
    )

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            rdap = await lookup_domain_age_rdap("fresh-phish-example.org", settings, client=client)
            intel = await verify_url_threat_intel("https://fresh-phish-example.org/login", settings, client=client)
            return rdap, intel

    rdap, intel = asyncio.run(_run())
    assert rdap.status == "ok"
    assert rdap.domain_age_days is not None and 4 <= rdap.domain_age_days <= 6
    assert rdap.registrar == "EXAMPLE-REG"
    assert intel.verdict == "malicious"
    assert intel.confirmed_malicious is True
    assert intel.detections == 5


def test_analyze_url_endpoint_persists_enforces_rbac_and_workspace_isolation(
    client: TestClient,
) -> None:
    owner = _register(client, "owner@urlsec.io", "Owner")
    viewer = _register(client, "viewer@urlsec.io", "Viewer")
    outsider = _register(client, "outsider@other.io", "Outsider")

    owner_headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}
    workspace_id = owner["active_workspace"]["id"]

    # Owner adds viewer to workspace.
    assert (
        client.post(
            "/api/settings/members",
            headers=owner_headers,
            json={"email": "viewer@urlsec.io", "role": "viewer"},
        ).status_code
        == 201
    )
    switched = client.post(
        "/api/auth/switch-workspace",
        headers={"Authorization": f"Bearer {viewer['tokens']['access_token']}"},
        json={"workspace_id": workspace_id},
    )
    viewer_headers = {"Authorization": f"Bearer {switched.json()['tokens']['access_token']}"}
    outsider_headers = {"Authorization": f"Bearer {outsider['tokens']['access_token']}"}

    # Viewer cannot submit new URL scans (analyst+ required).
    denied = client.post(
        "/api/analyze/url",
        headers=viewer_headers,
        json={"url": "https://example.com", "inspect_network": False},
    )
    assert denied.status_code == 403

    # Owner submits benign URL and high-risk phishing URL.
    benign_resp = client.post(
        "/api/analyze/url",
        headers=owner_headers,
        json={"url": "https://example.com/security", "inspect_network": False},
    )
    assert benign_resp.status_code == 200
    benign_body = benign_resp.json()
    assert benign_body["classification"] == "benign"
    assert benign_body["risk_score"] < 30
    assert benign_body["ml_prediction"]["status"] == "active"
    assert benign_body["ml_prediction"]["probability"] < 0.5
    assert benign_body["ml_prediction"]["model_version"] == "url-xgb-v1.0.0"

    phish_resp = client.post(
        "/api/analyze/url",
        headers=owner_headers,
        json={
            "url": "http://paypal.com.verify-account.tk/login/confirm.exe",
            "inspect_network": False,
        },
    )
    assert phish_resp.status_code == 200
    phish_body = phish_resp.json()
    assert phish_body["classification"] == "malicious"
    assert phish_body["risk_score"] >= 65
    assert phish_body["intel_verification"]["verdict"] == "unavailable"

    # Viewer CAN inspect scan history & detail in the same workspace.
    history = client.get("/api/analyze/url/history", headers=viewer_headers)
    assert history.status_code == 200
    assert history.json()["pagination"]["total_items"] == 2

    detail = client.get(f"/api/analyze/url/{phish_body['id']}", headers=viewer_headers)
    assert detail.status_code == 200
    assert detail.json()["id"] == phish_body["id"]

    # Outsider from another workspace gets 404 (workspace isolation).
    cross_ws = client.get(f"/api/analyze/url/{phish_body['id']}", headers=outsider_headers)
    assert cross_ws.status_code == 404
