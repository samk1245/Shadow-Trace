"""Shared ThreatIndicator (IOC) upsert, inference, and risk classification utilities."""

import ipaddress
import re
import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.intelligence import ThreatIndicator

_SHA256_RE = re.compile(r"^[A-Fa-f0-9]{64}$")
_EMAIL_RE = re.compile(r"^[^@\s]{1,128}@[^@\s.]+\.[^@\s]{2,}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{3,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)


def infer_ioc_type(raw_value: str) -> str | None:
    """Classify a raw indicator string into sha256, url, ip, email, or domain."""
    val = raw_value.strip()
    if not val or val.startswith("#"):
        return None
    if _SHA256_RE.fullmatch(val):
        return "sha256"
    lowered = val.lower()
    if lowered.startswith(("http://", "https://")) and len(val) >= 10:
        return "url"
    try:
        ipaddress.ip_address(val)
        return "ip"
    except ValueError:
        pass
    if _EMAIL_RE.fullmatch(val):
        return "email"
    if _DOMAIN_RE.fullmatch(val):
        return "domain"
    return None


def classify_risk_score(risk_score: int) -> str:
    """Map a normalized 0-100 risk score into benign, suspicious, or malicious."""
    if risk_score >= 65:
        return "malicious"
    if risk_score >= 30:
        return "suspicious"
    return "benign"


def severity_from_score(risk_score: int, classification: str) -> str:
    """Derive IOC severity tier from risk score and classification."""
    if risk_score >= 85:
        return "critical"
    if classification == "malicious" or risk_score >= 65:
        return "high"
    if classification == "suspicious" or risk_score >= 30:
        return "medium"
    return "low"


async def upsert_threat_indicator(
    db: AsyncSession,
    *,
    workspace_id: uuid.UUID,
    user_id: uuid.UUID | None,
    ioc_type: str,
    ioc_value: str,
    category: str,
    severity: str,
    confidence: float,
    source: str,
    is_confirmed_malicious: bool,
    tags: list[str],
    notes: str | None = None,
) -> ThreatIndicator:
    """Create or update a workspace-scoped ThreatIndicator without duplicating keys."""
    now = datetime.now(UTC)
    bounded_confidence = round(max(0.0, min(1.0, confidence)), 2)

    existing = await db.scalar(
        select(ThreatIndicator).where(
            ThreatIndicator.workspace_id == workspace_id,
            ThreatIndicator.ioc_type == ioc_type,
            ThreatIndicator.ioc_value == ioc_value,
        )
    )
    if existing is not None:
        existing.last_seen_at = now
        existing.severity = severity
        existing.confidence = max(existing.confidence, bounded_confidence)
        merged_tags = sorted({*(existing.tags or []), *tags})
        existing.tags = merged_tags
        if notes and not existing.notes:
            existing.notes = notes
        if is_confirmed_malicious:
            existing.is_confirmed_malicious = True
            existing.source = "external_intel"
        return existing

    indicator = ThreatIndicator(
        workspace_id=workspace_id,
        created_by_user_id=user_id,
        ioc_type=ioc_type,
        ioc_value=ioc_value,
        category=category,
        severity=severity,
        confidence=bounded_confidence,
        source=source,
        is_confirmed_malicious=is_confirmed_malicious,
        tags=sorted(set(tags)),
        notes=notes,
        first_seen_at=now,
        last_seen_at=now,
    )
    db.add(indicator)
    await db.flush()
    return indicator
