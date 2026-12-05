"""Append-only security audit logging service with secret scrubbing."""

import uuid
from typing import Any, Literal

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.governance import AuditLog

_SENSITIVE_DETAIL_KEYS = {
    "password",
    "current_password",
    "new_password",
    "password_hash",
    "token",
    "access_token",
    "refresh_token",
    "secret",
    "authorization",
    "api_key",
}


def extract_client_ip(request: Request | None) -> str | None:
    """Extract a bounded client IP address from the incoming FastAPI request."""
    if request is None:
        return None
    forwarded = request.headers.get("X-Forwarded-For", "").strip()
    if forwarded:
        first_hop = forwarded.split(",", 1)[0].strip()
        if first_hop:
            return first_hop[:45]
    if request.client and request.client.host:
        return request.client.host[:45]
    return None


def extract_user_agent(request: Request | None) -> str | None:
    """Extract a bounded User-Agent header from the incoming FastAPI request."""
    if request is None:
        return None
    ua = request.headers.get("User-Agent", "").strip()
    return ua[:512] if ua else None


def sanitize_audit_details(details: dict[str, Any] | None) -> dict[str, Any]:
    """Recursively redact sensitive keys from audit log JSON payloads."""
    if not details:
        return {}
    sanitized: dict[str, Any] = {}
    for key, value in details.items():
        if str(key).lower() in _SENSITIVE_DETAIL_KEYS:
            sanitized[key] = "[REDACTED]"
        elif isinstance(value, dict):
            sanitized[key] = sanitize_audit_details(value)
        else:
            sanitized[key] = value
    return sanitized


async def record_audit_event(
    db: AsyncSession,
    *,
    action: str,
    resource_type: str,
    status: Literal["success", "failure", "denied"],
    workspace_id: uuid.UUID | None = None,
    actor_user_id: uuid.UUID | None = None,
    resource_id: str | None = None,
    request: Request | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Stage an append-only AuditLog record in the active database session."""
    entry = AuditLog(
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        action=action[:100],
        resource_type=resource_type[:64],
        resource_id=resource_id[:64] if resource_id else None,
        ip_address=extract_client_ip(request),
        user_agent=extract_user_agent(request),
        status=status,
        details=sanitize_audit_details(details),
    )
    db.add(entry)
    return entry
