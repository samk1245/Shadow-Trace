"""Role-based access control policy definitions and client context helpers."""

from typing import Literal

RoleName = Literal["owner", "admin", "analyst", "viewer"]

ROLE_HIERARCHY: dict[str, int] = {
    "viewer": 1,
    "analyst": 2,
    "admin": 3,
    "owner": 4,
}

ROLE_CAPABILITIES: list[dict[str, object]] = [
    {
        "role": "owner",
        "level": 4,
        "summary": "Full workspace authority including billing/type settings, admin promotion, and audit visibility.",
        "permissions": [
            "Update workspace profile and account type",
            "Invite, promote, demote, and remove any member",
            "Inspect append-only security audit logs",
            "Run all threat analyses, manage IOCs, incidents, and PDF reports",
        ],
    },
    {
        "role": "admin",
        "level": 3,
        "summary": "Operational workspace administrator managing analysts, viewers, and audit logs.",
        "permissions": [
            "Update workspace name",
            "Invite and manage analyst/viewer memberships",
            "Inspect append-only security audit logs",
            "Run all threat analyses, manage IOCs, incidents, and PDF reports",
        ],
    },
    {
        "role": "analyst",
        "level": 2,
        "summary": "Security investigator running scans, triaging incidents, and exporting briefs.",
        "permissions": [
            "Run URL, File, Email, and Login Anomaly analyses",
            "Manage threat indicators (IOCs) and incident triage",
            "Query AI assistant and generate PDF incident reports",
            "Manage personal authentication sessions",
        ],
    },
    {
        "role": "viewer",
        "level": 1,
        "summary": "Read-only observer for executive posture and incident review.",
        "permissions": [
            "View overview posture, saved analyses, IOCs, and incidents",
            "Download existing PDF reports",
            "Manage personal authentication sessions",
        ],
    },
]


def has_minimum_role(actual_role: str, minimum_role: RoleName) -> bool:
    """Return True if actual_role satisfies or exceeds minimum_role."""
    return ROLE_HIERARCHY.get(actual_role, 0) >= ROLE_HIERARCHY.get(minimum_role, 99)


def derive_device_label(user_agent: str | None) -> str:
    """Summarize a User-Agent header into a concise device label for session display."""
    if not user_agent:
        return "API Client"
    ua = user_agent.lower()
    if "edg/" in ua:
        browser = "Edge"
    elif "chrome/" in ua and "chromium" not in ua:
        browser = "Chrome"
    elif "firefox/" in ua:
        browser = "Firefox"
    elif "safari/" in ua and "chrome/" not in ua:
        browser = "Safari"
    elif "curl" in ua:
        return "cURL CLI"
    elif "python" in ua or "httpx" in ua or "testclient" in ua:
        return "Python / API Client"
    else:
        browser = "Web Client"

    if "windows" in ua:
        os_name = "Windows"
    elif "mac os" in ua or "macintosh" in ua:
        os_name = "macOS"
    elif "linux" in ua:
        os_name = "Linux"
    elif "android" in ua:
        os_name = "Android"
    elif "iphone" in ua or "ipad" in ua:
        os_name = "iOS"
    else:
        os_name = "Unknown OS"

    return f"{browser} on {os_name}"
