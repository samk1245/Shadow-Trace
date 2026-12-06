"""Integration and unit tests for Phase 4 Static File & Email Phishing Analyzers."""

import io
import zipfile
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.services.threat_intel import verify_hash_threat_intel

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


def test_file_analyzer_detects_spoofed_magic_bytes_double_ext_bidi_and_archives(
    client: TestClient,
) -> None:
    owner = _register(client, "owner@filesec.io", "Owner")
    viewer = _register(client, "viewer@filesec.io", "Viewer")
    outsider = _register(client, "outsider@filesec.io", "Outsider")

    owner_headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}
    ws_id = owner["active_workspace"]["id"]

    assert (
        client.post(
            "/api/settings/members",
            headers=owner_headers,
            json={"email": "viewer@filesec.io", "role": "viewer"},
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

    # Viewer cannot upload files for analysis
    denied = client.post(
        "/api/analyze/file",
        headers=viewer_headers,
        files={"file": ("notes.txt", b"hello security team", "text/plain")},
    )
    assert denied.status_code == 403

    # 1. Benign plain text
    benign = client.post(
        "/api/analyze/file",
        headers=owner_headers,
        files={"file": ("readme.txt", b"Quarterly security checklist without active content.", "text/plain")},
    )
    assert benign.status_code == 200
    benign_body = benign.json()
    assert benign_body["classification"] == "benign"
    assert benign_body["risk_score"] < 30
    assert len(benign_body["sha256_hash"]) == 64

    # 2. Extension vs magic-byte mismatch + double extension + bidi override + path traversal
    spoof_bytes = b"MZ\x90\x00\x03\x00\x00\x00powershell -EncodedCommand SGVsbG8AVwBvAHIAbABkAA=="
    spoof = client.post(
        "/api/analyze/file",
        headers=owner_headers,
        files={"file": ("../../invoice.\u202epdf.exe", spoof_bytes, "application/pdf")},
    )
    assert spoof.status_code == 200
    spoof_body = spoof.json()
    assert spoof_body["classification"] == "malicious"
    assert spoof_body["risk_score"] >= 65
    assert ".." not in spoof_body["sanitized_filename"]
    assert spoof_body["metadata_summary"]["double_extension_detected"] is True
    assert spoof_body["metadata_summary"]["has_unicode_bidi_override"] is True
    assert spoof_body["metadata_summary"]["executable_format"] is True
    codes = {ind["code"] for ind in spoof_body["indicators"]}
    assert "double_extension_spoof" in codes
    assert "unicode_bidi_override" in codes
    assert "suspicious_script_patterns" in codes

    # 3. Magic mismatch (.pdf extension with MZ payload)
    mismatch = client.post(
        "/api/analyze/file",
        headers=owner_headers,
        files={"file": ("statement.pdf", b"MZ\x90\x00fake-pe-binary", "application/pdf")},
    )
    assert mismatch.status_code == 200
    assert mismatch.json()["metadata_summary"]["extension_magic_mismatch"] is True
    assert mismatch.json()["classification"] == "malicious"

    # 4. ZIP archive containing nested executable & macro marker
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("word/vbaProject.bin", b"AutoOpen Workbook_Open VBA Macros")
        zf.writestr("payload/launcher.ps1", b"Invoke-Expression (New-Object Net.WebClient)")
    zip_resp = client.post(
        "/api/analyze/file",
        headers=owner_headers,
        files={"file": ("bundle.zip", zip_buf.getvalue(), "application/zip")},
    )
    assert zip_resp.status_code == 200
    zip_body = zip_resp.json()
    assert zip_body["classification"] in {"suspicious", "malicious"}
    assert "payload/launcher.ps1" in zip_body["metadata_summary"]["archive_suspicious_entries"]

    # 5. History, viewer read, and cross-workspace isolation
    hist = client.get("/api/analyze/file/history", headers=viewer_headers)
    assert hist.status_code == 200
    assert hist.json()["pagination"]["total_items"] == 4

    detail = client.get(f"/api/analyze/file/{spoof_body['id']}", headers=viewer_headers)
    assert detail.status_code == 200

    outsider_detail = client.get(f"/api/analyze/file/{spoof_body['id']}", headers=outsider_headers)
    assert outsider_detail.status_code == 404


def test_file_hash_intel_adapter_parses_virustotal_and_rejects_empty_upload(
    client: TestClient,
) -> None:
    import asyncio

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 12,
                            "suspicious": 2,
                            "harmless": 50,
                            "undetected": 4,
                        }
                    }
                }
            },
        )

    settings = Settings(APP_ENV="test", VIRUSTOTAL_API_KEY="vt-file-key")

    async def _run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            return await verify_hash_threat_intel("a" * 64, settings, client=http_client)

    intel = asyncio.run(_run())
    assert intel.verdict == "malicious"
    assert intel.confirmed_malicious is True
    assert intel.detections == 14

    owner = _register(client, "emptycheck@filesec.io", "EmptyCheck")
    headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}
    empty_resp = client.post(
        "/api/analyze/file",
        headers=headers,
        files={"file": ("empty.txt", b"", "text/plain")},
    )
    assert empty_resp.status_code == 400


def test_email_analyzer_inspects_eml_samples_headers_and_pasted_content(
    client: TestClient,
) -> None:
    owner = _register(client, "owner@mailsec.io", "MailOwner")
    outsider = _register(client, "outsider@mailsec.io", "MailOutsider")
    headers = {"Authorization": f"Bearer {owner['tokens']['access_token']}"}
    outsider_headers = {"Authorization": f"Bearer {outsider['tokens']['access_token']}"}

    phish_eml = (REPO_ROOT / "datasets" / "emails" / "sample_phishing_paypal.eml").read_bytes()
    legit_eml = (REPO_ROOT / "datasets" / "emails" / "sample_legitimate_github.eml").read_bytes()

    phish_resp = client.post(
        "/api/analyze/email/eml",
        headers=headers,
        files={"file": ("sample_phishing_paypal.eml", phish_eml, "message/rfc822")},
    )
    assert phish_resp.status_code == 200
    phish = phish_resp.json()
    assert phish["classification"] == "malicious"
    assert phish["risk_score"] >= 65
    assert phish["spf_status"] == "fail"
    assert phish["dkim_status"] == "fail"
    assert phish["dmarc_status"] == "fail"
    codes = {ind["code"] for ind in phish["indicators"]}
    assert "reply_to_mismatch" in codes
    assert "display_name_spoofing" in codes
    assert "deceptive_anchor_links" in codes
    assert "dangerous_attachment_types" in codes

    legit_resp = client.post(
        "/api/analyze/email/eml",
        headers=headers,
        files={"file": ("sample_legitimate_github.eml", legit_eml, "message/rfc822")},
    )
    assert legit_resp.status_code == 200
    legit = legit_resp.json()
    assert legit["classification"] == "benign"
    assert legit["spf_status"] == "pass"
    assert legit["dkim_status"] == "pass"
    assert legit["dmarc_status"] == "pass"

    # Pasted text phishing email
    paste_resp = client.post(
        "/api/analyze/email",
        headers=headers,
        json={
            "source_type": "paste",
            "raw_email": (
                "Urgent security alert: verify your account within 24 hours at "
                "http://microsoft.com.login-check.xyz/auth/password or wire transfer invoice.pdf.exe"
            ),
        },
    )
    assert paste_resp.status_code == 200
    assert paste_resp.json()["classification"] in {"suspicious", "malicious"}

    # Reject non-email extension on /email/eml
    bad_ext = client.post(
        "/api/analyze/email/eml",
        headers=headers,
        files={"file": ("binary.exe", b"MZ\x90\x00", "application/octet-stream")},
    )
    assert bad_ext.status_code == 400

    # History & workspace isolation
    hist = client.get("/api/analyze/email/history", headers=headers)
    assert hist.status_code == 200
    assert hist.json()["pagination"]["total_items"] == 3

    assert client.get(f"/api/analyze/email/{phish['id']}", headers=outsider_headers).status_code == 404
