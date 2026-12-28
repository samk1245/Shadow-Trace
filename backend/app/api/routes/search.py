"""Global Workspace Search and Persisted Operator Search History API."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import delete, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_current_auth, get_db
from app.core.exceptions import BadRequestError, ResourceNotFoundError
from app.models.analyses import EmailAnalysis, FileAnalysis, LoginEvent, UrlAnalysis
from app.models.auth import User
from app.models.governance import AuditLog, SearchHistoryEntry
from app.models.intelligence import SecurityIncident, ThreatIndicator
from app.schemas.activity_search import (
    GlobalSearchMatch,
    GlobalSearchResponse,
    SearchHistoryItem,
    SearchHistoryListResponse,
)
from app.schemas.auth import MessageResponse
from app.services.auth_service import ensure_utc

router = APIRouter(prefix="/search", tags=["Global Search & History"])


@router.get(
    "",
    response_model=GlobalSearchResponse,
    summary="Run global workspace search across IOCs, incidents, scans, logins, and admin audit logs",
)
async def global_workspace_search(
    q: str = Query(min_length=2, max_length=256),
    limit_per_module: int = Query(default=6, ge=1, le=25),
    record_history: bool = Query(default=False),
    scope: str = Query(default="global", max_length=32),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> GlobalSearchResponse:
    """Search every workspace domain table (including audit logs for owners/admins)."""
    cleaned = q.strip()
    if len(cleaned) < 2:
        raise BadRequestError("Search query must contain at least 2 characters.")

    ws_id = auth.workspace.id
    needle = f"%{cleaned}%"
    is_admin = auth.role in {"owner", "admin"}

    matches: list[GlobalSearchMatch] = []
    counts: dict[str, int] = {
        "ioc": 0,
        "incident": 0,
        "url": 0,
        "file": 0,
        "email": 0,
        "login": 0,
    }
    if is_admin:
        counts["audit"] = 0

    ioc_rows = (
        await db.scalars(
            select(ThreatIndicator)
            .where(
                ThreatIndicator.workspace_id == ws_id,
                or_(
                    ThreatIndicator.ioc_value.ilike(needle),
                    ThreatIndicator.category.ilike(needle),
                    ThreatIndicator.notes.ilike(needle),
                ),
            )
            .order_by(ThreatIndicator.last_seen_at.desc())
            .limit(limit_per_module)
        )
    ).all()
    for row in ioc_rows:
        counts["ioc"] += 1
        matches.append(
            GlobalSearchMatch(
                module="ioc",
                record_id=str(row.id),
                title=f"[{row.ioc_type.upper()}] {row.ioc_value}",
                subtitle=f"{row.category} · source={row.source}",
                verdict_or_severity="confirmed" if row.is_confirmed_malicious else row.severity,
                timestamp=ensure_utc(row.last_seen_at),
            )
        )

    inc_rows = (
        await db.scalars(
            select(SecurityIncident)
            .where(
                SecurityIncident.workspace_id == ws_id,
                or_(
                    SecurityIncident.title.ilike(needle),
                    SecurityIncident.description.ilike(needle),
                    SecurityIncident.correlation_key.ilike(needle),
                ),
            )
            .order_by(SecurityIncident.created_at.desc())
            .limit(limit_per_module)
        )
    ).all()
    for row in inc_rows:
        counts["incident"] += 1
        matches.append(
            GlobalSearchMatch(
                module="incident",
                record_id=str(row.id),
                title=row.title,
                subtitle=f"status={row.status} · risk={row.risk_score}/100",
                verdict_or_severity=row.severity,
                timestamp=ensure_utc(row.created_at),
            )
        )

    url_rows = (
        await db.scalars(
            select(UrlAnalysis)
            .where(
                UrlAnalysis.workspace_id == ws_id,
                or_(
                    UrlAnalysis.submitted_url.ilike(needle),
                    UrlAnalysis.normalized_url.ilike(needle),
                    UrlAnalysis.registered_domain.ilike(needle),
                ),
            )
            .order_by(UrlAnalysis.created_at.desc())
            .limit(limit_per_module)
        )
    ).all()
    for row in url_rows:
        counts["url"] += 1
        matches.append(
            GlobalSearchMatch(
                module="url",
                record_id=str(row.id),
                title=row.normalized_url[:140],
                subtitle=f"domain={row.registered_domain} · risk={row.risk_score}/100",
                verdict_or_severity=row.classification,
                timestamp=ensure_utc(row.created_at),
            )
        )

    file_rows = (
        await db.scalars(
            select(FileAnalysis)
            .where(
                FileAnalysis.workspace_id == ws_id,
                or_(
                    FileAnalysis.sanitized_filename.ilike(needle),
                    FileAnalysis.sha256_hash.ilike(needle),
                    FileAnalysis.md5_hash.ilike(needle),
                    FileAnalysis.magic_type.ilike(needle),
                ),
            )
            .order_by(FileAnalysis.created_at.desc())
            .limit(limit_per_module)
        )
    ).all()
    for row in file_rows:
        counts["file"] += 1
        matches.append(
            GlobalSearchMatch(
                module="file",
                record_id=str(row.id),
                title=row.sanitized_filename,
                subtitle=f"SHA-256 {row.sha256_hash[:16]}... · risk={row.risk_score}/100",
                verdict_or_severity=row.classification,
                timestamp=ensure_utc(row.created_at),
            )
        )

    email_rows = (
        await db.scalars(
            select(EmailAnalysis)
            .where(
                EmailAnalysis.workspace_id == ws_id,
                or_(
                    EmailAnalysis.sender_email.ilike(needle),
                    EmailAnalysis.sender_display_name.ilike(needle),
                    EmailAnalysis.reply_to_email.ilike(needle),
                    EmailAnalysis.subject.ilike(needle),
                ),
            )
            .order_by(EmailAnalysis.created_at.desc())
            .limit(limit_per_module)
        )
    ).all()
    for row in email_rows:
        counts["email"] += 1
        matches.append(
            GlobalSearchMatch(
                module="email",
                record_id=str(row.id),
                title=row.subject or row.sender_email or "Analyzed Email",
                subtitle=f"sender={row.sender_email or 'unknown'} · risk={row.risk_score}/100",
                verdict_or_severity=row.classification,
                timestamp=ensure_utc(row.created_at),
            )
        )

    login_rows = (
        await db.scalars(
            select(LoginEvent)
            .where(
                LoginEvent.workspace_id == ws_id,
                or_(
                    LoginEvent.username.ilike(needle),
                    LoginEvent.source_ip.ilike(needle),
                    LoginEvent.city.ilike(needle),
                ),
            )
            .order_by(LoginEvent.event_timestamp.desc())
            .limit(limit_per_module)
        )
    ).all()
    for row in login_rows:
        counts["login"] += 1
        matches.append(
            GlobalSearchMatch(
                module="login",
                record_id=str(row.import_batch_id),
                title=f"{row.username} @ {row.source_ip}",
                subtitle=f"status={row.status} · anomaly_score={row.anomaly_score:.2f}",
                verdict_or_severity="anomalous" if row.is_anomalous else "normal",
                timestamp=ensure_utc(row.event_timestamp),
            )
        )

    if is_admin:
        audit_rows = (
            await db.execute(
                select(AuditLog, User.email)
                .outerjoin(User, AuditLog.actor_user_id == User.id)
                .where(
                    AuditLog.workspace_id == ws_id,
                    or_(
                        AuditLog.action.ilike(needle),
                        AuditLog.resource_type.ilike(needle),
                        AuditLog.ip_address.ilike(needle),
                        User.email.ilike(needle),
                    ),
                )
                .order_by(AuditLog.created_at.desc())
                .limit(limit_per_module)
            )
        ).all()
        for row, actor_email in audit_rows:
            counts["audit"] += 1
            matches.append(
                GlobalSearchMatch(
                    module="audit",
                    record_id=str(row.id),
                    title=f"Audit: {row.action}",
                    subtitle=f"{actor_email or 'system'} · {row.resource_type}",
                    verdict_or_severity=row.status,
                    timestamp=ensure_utc(row.created_at),
                )
            )

    matches.sort(key=lambda item: item.timestamp, reverse=True)

    if record_history:
        existing_same = await db.scalar(
            select(SearchHistoryEntry).where(
                SearchHistoryEntry.workspace_id == ws_id,
                SearchHistoryEntry.user_id == auth.user.id,
                SearchHistoryEntry.query == cleaned,
            )
        )
        now = datetime.now(UTC)
        if existing_same is not None:
            existing_same.result_count = len(matches)
            existing_same.scope = scope[:32]
            existing_same.created_at = now
        else:
            db.add(
                SearchHistoryEntry(
                    workspace_id=ws_id,
                    user_id=auth.user.id,
                    query=cleaned[:256],
                    scope=scope[:32],
                    result_count=len(matches),
                    created_at=now,
                )
            )
        await db.commit()

    return GlobalSearchResponse(
        query=cleaned,
        total_matches=len(matches),
        matches_by_module=counts,
        matches=matches,
    )


@router.get(
    "/history",
    response_model=SearchHistoryListResponse,
    summary="List persisted search history for the active user and workspace",
)
async def list_search_history(
    limit: int = Query(default=12, ge=1, le=50),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> SearchHistoryListResponse:
    """Return recent saved search queries scoped to user and active workspace."""
    rows = (
        await db.scalars(
            select(SearchHistoryEntry)
            .where(
                SearchHistoryEntry.workspace_id == auth.workspace.id,
                SearchHistoryEntry.user_id == auth.user.id,
            )
            .order_by(SearchHistoryEntry.created_at.desc())
            .limit(limit)
        )
    ).all()
    return SearchHistoryListResponse(
        items=[
            SearchHistoryItem(
                id=row.id,
                query=row.query,
                scope=row.scope,
                result_count=row.result_count,
                created_at=ensure_utc(row.created_at),
            )
            for row in rows
        ]
    )


@router.delete(
    "/history/{entry_id}",
    response_model=MessageResponse,
    summary="Remove a single search history entry",
)
async def delete_search_history_item(
    entry_id: uuid.UUID,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Delete one search history item belonging to the signed-in user in this workspace."""
    entry = await db.scalar(
        select(SearchHistoryEntry).where(
            SearchHistoryEntry.id == entry_id,
            SearchHistoryEntry.workspace_id == auth.workspace.id,
            SearchHistoryEntry.user_id == auth.user.id,
        )
    )
    if entry is None:
        raise ResourceNotFoundError("Search history entry not found.")
    await db.delete(entry)
    await db.commit()
    return MessageResponse(message="Search history entry removed.")


@router.delete(
    "/history",
    response_model=MessageResponse,
    summary="Clear all saved search history for the active workspace",
)
async def clear_search_history(
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Clear all saved search history entries for the signed-in user in this workspace."""
    await db.execute(
        delete(SearchHistoryEntry).where(
            SearchHistoryEntry.workspace_id == auth.workspace.id,
            SearchHistoryEntry.user_id == auth.user.id,
        )
    )
    await db.commit()
    return MessageResponse(message="Search history cleared.")
