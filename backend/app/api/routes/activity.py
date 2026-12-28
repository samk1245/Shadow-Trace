"""Unified Activity Monitoring, Event Tracking, Exports, and Recently Accessed Records API."""

from __future__ import annotations

import csv
import io
import json
import math
import uuid
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy import case, delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_current_auth, get_db
from app.core.security import sanitize_csv_cell
from app.models.analyses import EmailAnalysis, FileAnalysis, LoginEvent, UrlAnalysis
from app.models.auth import User
from app.models.governance import AuditLog, RecentRecordAccess
from app.models.intelligence import IncidentIndicatorLink, SecurityIncident, ThreatIndicator
from app.schemas.activity_search import (
    ActivityCategory,
    ActivityEventItem,
    ActivityFeedResponse,
    RecentRecordCreateRequest,
    RecentRecordItem,
    RecentRecordListResponse,
    RiskLevel,
)
from app.schemas.auth import MessageResponse
from app.schemas.common import PaginationMeta
from app.services.audit import record_audit_event
from app.services.auth_service import ensure_utc
from app.services.pdf_reporter import generate_tabular_pdf_bytes

router = APIRouter(prefix="/activity", tags=["Activity Monitoring & Recent Records"])

_HIGH_TOKENS = {"malicious", "critical", "high", "anomalous", "denied", "failure"}
_MEDIUM_TOKENS = {"suspicious", "medium", "warning"}


def _classify_risk_level(verdict_or_severity: str) -> RiskLevel:
    token = verdict_or_severity.strip().lower()
    if token in _HIGH_TOKENS:
        return "high"
    if token in _MEDIUM_TOKENS:
        return "medium"
    if token in {"benign", "low", "baseline", "success"}:
        return "low"
    return "info"


async def _collect_workspace_activity(
    db: AsyncSession,
    *,
    auth: AuthContext,
    q: str | None = None,
    category: ActivityCategory | None = None,
    risk_level: RiskLevel | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    sort_dir: Literal["asc", "desc"] = "desc",
    per_source_limit: int = 120,
) -> tuple[list[ActivityEventItem], dict[str, int]]:
    """Aggregate real workspace events across all modules with tenant & RBAC isolation."""
    ws_id = auth.workspace.id
    is_admin = auth.role in {"owner", "admin"}
    from_utc = ensure_utc(date_from) if date_from is not None else None
    to_utc = ensure_utc(date_to) if date_to is not None else None

    selected_cats = (
        {category}
        if category is not None
        else ({"url", "file", "email", "login", "ioc", "incident", "audit"} if is_admin else {"url", "file", "email", "login", "ioc", "incident"})
    )

    events: list[ActivityEventItem] = []

    if "url" in selected_cats:
        url_filters = [UrlAnalysis.workspace_id == ws_id]
        if from_utc:
            url_filters.append(UrlAnalysis.created_at >= from_utc)
        if to_utc:
            url_filters.append(UrlAnalysis.created_at <= to_utc)
        rows = (
            await db.execute(
                select(UrlAnalysis, User.email)
                .outerjoin(User, UrlAnalysis.user_id == User.id)
                .where(*url_filters)
                .order_by(UrlAnalysis.created_at.desc())
                .limit(per_source_limit)
            )
        ).all()
        for row, actor_email in rows:
            events.append(
                ActivityEventItem(
                    id=f"url:{row.id}",
                    entity_type="url",
                    entity_id=str(row.id),
                    title=row.normalized_url[:180],
                    detail=f"Domain {row.registered_domain} · Risk {row.risk_score}/100 · Intel={row.intel_verdict}",
                    verdict_or_severity=row.classification,
                    risk_level=_classify_risk_level(row.classification),
                    actor_email=actor_email,
                    timestamp=ensure_utc(row.created_at),
                )
            )

    if "file" in selected_cats:
        file_filters = [FileAnalysis.workspace_id == ws_id]
        if from_utc:
            file_filters.append(FileAnalysis.created_at >= from_utc)
        if to_utc:
            file_filters.append(FileAnalysis.created_at <= to_utc)
        rows = (
            await db.execute(
                select(FileAnalysis, User.email)
                .outerjoin(User, FileAnalysis.user_id == User.id)
                .where(*file_filters)
                .order_by(FileAnalysis.created_at.desc())
                .limit(per_source_limit)
            )
        ).all()
        for row, actor_email in rows:
            events.append(
                ActivityEventItem(
                    id=f"file:{row.id}",
                    entity_type="file",
                    entity_id=str(row.id),
                    title=row.sanitized_filename,
                    detail=f"{row.magic_type} · SHA-256 {row.sha256_hash[:14]}... · Risk {row.risk_score}/100",
                    verdict_or_severity=row.classification,
                    risk_level=_classify_risk_level(row.classification),
                    actor_email=actor_email,
                    timestamp=ensure_utc(row.created_at),
                )
            )

    if "email" in selected_cats:
        email_filters = [EmailAnalysis.workspace_id == ws_id]
        if from_utc:
            email_filters.append(EmailAnalysis.created_at >= from_utc)
        if to_utc:
            email_filters.append(EmailAnalysis.created_at <= to_utc)
        rows = (
            await db.execute(
                select(EmailAnalysis, User.email)
                .outerjoin(User, EmailAnalysis.user_id == User.id)
                .where(*email_filters)
                .order_by(EmailAnalysis.created_at.desc())
                .limit(per_source_limit)
            )
        ).all()
        for row, actor_email in rows:
            events.append(
                ActivityEventItem(
                    id=f"email:{row.id}",
                    entity_type="email",
                    entity_id=str(row.id),
                    title=(row.subject or row.sender_email or "Analyzed Email")[:180],
                    detail=(
                        f"Sender {row.sender_email or 'unknown'} · SPF={row.spf_status} "
                        f"DKIM={row.dkim_status} DMARC={row.dmarc_status} · Risk {row.risk_score}/100"
                    ),
                    verdict_or_severity=row.classification,
                    risk_level=_classify_risk_level(row.classification),
                    actor_email=actor_email,
                    timestamp=ensure_utc(row.created_at),
                )
            )

    if "login" in selected_cats:
        login_filters = [LoginEvent.workspace_id == ws_id]
        if from_utc:
            login_filters.append(LoginEvent.created_at >= from_utc)
        if to_utc:
            login_filters.append(LoginEvent.created_at <= to_utc)
        anomalous_expr = func.sum(case((LoginEvent.is_anomalous.is_(True), 1), else_=0))
        batch_rows = (
            await db.execute(
                select(
                    LoginEvent.import_batch_id,
                    func.count(LoginEvent.id).label("total_events"),
                    anomalous_expr.label("anomalous_events"),
                    func.count(func.distinct(LoginEvent.username)).label("unique_users"),
                    func.max(LoginEvent.anomaly_score).label("max_score"),
                    func.max(LoginEvent.created_at).label("created_at"),
                )
                .where(*login_filters)
                .group_by(LoginEvent.import_batch_id)
                .order_by(func.max(LoginEvent.created_at).desc())
                .limit(per_source_limit)
            )
        ).all()
        for row in batch_rows:
            anom = int(row.anomalous_events or 0)
            verdict = "anomalous" if anom > 0 else "baseline"
            events.append(
                ActivityEventItem(
                    id=f"login:{row.import_batch_id}",
                    entity_type="login",
                    entity_id=str(row.import_batch_id),
                    title=f"Auth Batch {str(row.import_batch_id)[:8]}",
                    detail=(
                        f"{anom}/{int(row.total_events)} anomalous · {int(row.unique_users)} users · "
                        f"peak {float(row.max_score or 0.0):.2f}"
                    ),
                    verdict_or_severity=verdict,
                    risk_level=_classify_risk_level(verdict),
                    actor_email=None,
                    timestamp=ensure_utc(row.created_at),
                )
            )

    if "ioc" in selected_cats:
        ioc_filters = [ThreatIndicator.workspace_id == ws_id]
        if from_utc:
            ioc_filters.append(ThreatIndicator.last_seen_at >= from_utc)
        if to_utc:
            ioc_filters.append(ThreatIndicator.last_seen_at <= to_utc)
        rows = (
            await db.execute(
                select(ThreatIndicator, User.email)
                .outerjoin(User, ThreatIndicator.created_by_user_id == User.id)
                .where(*ioc_filters)
                .order_by(ThreatIndicator.last_seen_at.desc())
                .limit(per_source_limit)
            )
        ).all()
        for row, actor_email in rows:
            events.append(
                ActivityEventItem(
                    id=f"ioc:{row.id}",
                    entity_type="ioc",
                    entity_id=str(row.id),
                    title=f"[{row.ioc_type.upper()}] {row.ioc_value[:160]}",
                    detail=f"{row.category} · {'Confirmed' if row.is_confirmed_malicious else row.source} · conf {row.confidence:.2f}",
                    verdict_or_severity=row.severity,
                    risk_level=_classify_risk_level(row.severity),
                    actor_email=actor_email,
                    timestamp=ensure_utc(row.last_seen_at),
                )
            )

    if "incident" in selected_cats:
        inc_filters = [SecurityIncident.workspace_id == ws_id]
        if from_utc:
            inc_filters.append(SecurityIncident.created_at >= from_utc)
        if to_utc:
            inc_filters.append(SecurityIncident.created_at <= to_utc)
        rows = (
            await db.execute(
                select(SecurityIncident, User.email)
                .outerjoin(User, SecurityIncident.owner_user_id == User.id)
                .where(*inc_filters)
                .order_by(SecurityIncident.created_at.desc())
                .limit(per_source_limit)
            )
        ).all()
        inc_ids = [r[0].id for r in rows]
        link_counts: dict[uuid.UUID, int] = {}
        if inc_ids:
            links = (
                await db.scalars(
                    select(IncidentIndicatorLink).where(
                        IncidentIndicatorLink.incident_id.in_(inc_ids)
                    )
                )
            ).all()
            for link in links:
                link_counts[link.incident_id] = link_counts.get(link.incident_id, 0) + 1
        for row, actor_email in rows:
            events.append(
                ActivityEventItem(
                    id=f"incident:{row.id}",
                    entity_type="incident",
                    entity_id=str(row.id),
                    title=row.title[:180],
                    detail=(
                        f"Status {row.status} · Risk {row.risk_score}/100 · "
                        f"{link_counts.get(row.id, 0)} linked IOC(s)"
                    ),
                    verdict_or_severity=row.severity,
                    risk_level=_classify_risk_level(row.severity),
                    actor_email=actor_email,
                    timestamp=ensure_utc(row.created_at),
                )
            )

    if "audit" in selected_cats and is_admin:
        audit_filters = [AuditLog.workspace_id == ws_id]
        if from_utc:
            audit_filters.append(AuditLog.created_at >= from_utc)
        if to_utc:
            audit_filters.append(AuditLog.created_at <= to_utc)
        rows = (
            await db.execute(
                select(AuditLog, User.email)
                .outerjoin(User, AuditLog.actor_user_id == User.id)
                .where(*audit_filters)
                .order_by(AuditLog.created_at.desc())
                .limit(per_source_limit)
            )
        ).all()
        for row, actor_email in rows:
            events.append(
                ActivityEventItem(
                    id=f"audit:{row.id}",
                    entity_type="audit",
                    entity_id=str(row.id),
                    title=f"Audit: {row.action}",
                    detail=f"Resource {row.resource_type} · IP {row.ip_address or 'unknown'}",
                    verdict_or_severity=row.status,
                    risk_level=_classify_risk_level(row.status),
                    actor_email=actor_email,
                    timestamp=ensure_utc(row.created_at),
                )
            )

    needle = q.strip().lower() if q and q.strip() else ""
    filtered: list[ActivityEventItem] = []
    counts_by_category: dict[str, int] = {
        "url": 0,
        "file": 0,
        "email": 0,
        "login": 0,
        "ioc": 0,
        "incident": 0,
        "audit": 0,
    }
    for evt in events:
        if risk_level is not None and evt.risk_level != risk_level:
            continue
        if needle:
            haystack = f"{evt.title} {evt.detail} {evt.verdict_or_severity} {evt.actor_email or ''}".lower()
            if needle not in haystack:
                continue
        counts_by_category[evt.entity_type] = counts_by_category.get(evt.entity_type, 0) + 1
        filtered.append(evt)

    filtered.sort(key=lambda item: item.timestamp, reverse=(sort_dir == "desc"))
    return filtered, counts_by_category


@router.get(
    "",
    response_model=ActivityFeedResponse,
    summary="Query unified workspace activity feed across analyzers, IOCs, incidents, and audit trail",
)
async def list_workspace_activity(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    q: str | None = Query(default=None, max_length=256),
    category: ActivityCategory | None = Query(default=None),
    risk_level: RiskLevel | None = Query(default=None),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    sort_dir: Literal["asc", "desc"] = Query(default="desc"),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ActivityFeedResponse:
    """Return a paginated, server-filtered chronological stream of workspace events."""
    events, counts = await _collect_workspace_activity(
        db,
        auth=auth,
        q=q,
        category=category,
        risk_level=risk_level,
        date_from=date_from,
        date_to=date_to,
        sort_dir=sort_dir,
    )
    total_items = len(events)
    total_pages = math.ceil(total_items / page_size) if total_items > 0 else 0
    start = (page - 1) * page_size
    page_items = events[start : start + page_size]

    return ActivityFeedResponse(
        items=page_items,
        counts_by_category=counts,
        pagination=PaginationMeta(
            page=page,
            page_size=page_size,
            total_items=total_items,
            total_pages=total_pages,
        ),
    )


@router.get(
    "/export",
    summary="Export filtered workspace activity monitoring report in CSV, JSON, or PDF format",
)
async def export_workspace_activity(
    request: Request,
    format: Literal["csv", "json", "pdf"] = Query(default="csv"),
    q: str | None = Query(default=None, max_length=256),
    category: ActivityCategory | None = Query(default=None),
    risk_level: RiskLevel | None = Query(default=None),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    sort_dir: Literal["asc", "desc"] = Query(default="desc"),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Export filtered activity telemetry with formula neutralization or sanitized ReportLab PDF."""
    events, _ = await _collect_workspace_activity(
        db,
        auth=auth,
        q=q,
        category=category,
        risk_level=risk_level,
        date_from=date_from,
        date_to=date_to,
        sort_dir=sort_dir,
        per_source_limit=200,
    )

    await record_audit_event(
        db,
        action="activity.exported",
        resource_type="activity_feed",
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={"format": format, "count": len(events), "category": category or "all"},
    )
    await db.commit()

    if format == "pdf":
        pdf_bytes = generate_tabular_pdf_bytes(
            title=f"ShadowTrace Activity Monitoring Report — {auth.workspace.name}",
            subtitle=(
                f"Generated by {auth.user.email} · {len(events)} event(s) · "
                f"{datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}"
            ),
            headers=["Timestamp (UTC)", "Category", "Verdict", "Title", "Detail"],
            rows=[
                [
                    evt.timestamp.strftime("%Y-%m-%d %H:%M"),
                    evt.entity_type.upper(),
                    evt.verdict_or_severity.upper(),
                    evt.title,
                    evt.detail,
                ]
                for evt in events[:250]
            ],
            col_widths_mm=[28, 20, 22, 52, 60],
        )
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": 'attachment; filename="shadowtrace-activity-report.pdf"'},
        )

    if format == "json":
        payload = [evt.model_dump(mode="json") for evt in events]
        return Response(
            content=json.dumps({"events": payload, "count": len(payload)}, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="shadowtrace-activity-report.json"'},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["timestamp", "category", "verdict_or_severity", "risk_level", "actor_email", "title", "detail"]
    )
    for evt in events:
        writer.writerow(
            [
                sanitize_csv_cell(evt.timestamp.isoformat()),
                sanitize_csv_cell(evt.entity_type),
                sanitize_csv_cell(evt.verdict_or_severity),
                sanitize_csv_cell(evt.risk_level),
                sanitize_csv_cell(evt.actor_email or ""),
                sanitize_csv_cell(evt.title),
                sanitize_csv_cell(evt.detail),
            ]
        )

    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="shadowtrace-activity-report.csv"'},
    )


@router.get(
    "/recent-records",
    response_model=RecentRecordListResponse,
    summary="List recently accessed investigation records for the signed-in operator",
)
async def list_recent_records(
    limit: int = Query(default=15, ge=1, le=50),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> RecentRecordListResponse:
    """Return recently viewed analyses, IOCs, and incidents scoped to user and workspace."""
    rows = (
        await db.scalars(
            select(RecentRecordAccess)
            .where(
                RecentRecordAccess.workspace_id == auth.workspace.id,
                RecentRecordAccess.user_id == auth.user.id,
            )
            .order_by(RecentRecordAccess.accessed_at.desc())
            .limit(limit)
        )
    ).all()
    return RecentRecordListResponse(
        items=[
            RecentRecordItem(
                id=row.id,
                entity_type=row.entity_type,  # type: ignore[arg-type]
                entity_id=row.entity_id,
                title=row.title,
                subtitle=row.subtitle,
                verdict_or_severity=row.verdict_or_severity,
                accessed_at=ensure_utc(row.accessed_at),
            )
            for row in rows
        ]
    )


@router.post(
    "/recent-records",
    response_model=RecentRecordItem,
    status_code=status.HTTP_201_CREATED,
    summary="Record a recently accessed analysis, IOC, or incident",
)
async def record_recent_access(
    payload: RecentRecordCreateRequest,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> RecentRecordItem:
    """Upsert a recently accessed record for the active user and workspace."""
    now = datetime.now(UTC)
    existing = await db.scalar(
        select(RecentRecordAccess).where(
            RecentRecordAccess.workspace_id == auth.workspace.id,
            RecentRecordAccess.user_id == auth.user.id,
            RecentRecordAccess.entity_type == payload.entity_type,
            RecentRecordAccess.entity_id == payload.entity_id,
        )
    )
    if existing is not None:
        existing.title = payload.title.strip()[:255]
        existing.subtitle = payload.subtitle.strip()[:300]
        existing.verdict_or_severity = payload.verdict_or_severity.strip()[:32]
        existing.accessed_at = now
        record = existing
    else:
        record = RecentRecordAccess(
            workspace_id=auth.workspace.id,
            user_id=auth.user.id,
            entity_type=payload.entity_type,
            entity_id=payload.entity_id.strip()[:64],
            title=payload.title.strip()[:255],
            subtitle=payload.subtitle.strip()[:300],
            verdict_or_severity=payload.verdict_or_severity.strip()[:32],
            accessed_at=now,
        )
        db.add(record)

    await db.commit()
    await db.refresh(record)
    return RecentRecordItem(
        id=record.id,
        entity_type=record.entity_type,  # type: ignore[arg-type]
        entity_id=record.entity_id,
        title=record.title,
        subtitle=record.subtitle,
        verdict_or_severity=record.verdict_or_severity,
        accessed_at=ensure_utc(record.accessed_at),
    )


@router.delete(
    "/recent-records",
    response_model=MessageResponse,
    summary="Clear recently accessed records for the signed-in operator",
)
async def clear_recent_records(
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Delete all recent record history entries for the signed-in user in this workspace."""
    await db.execute(
        delete(RecentRecordAccess).where(
            RecentRecordAccess.workspace_id == auth.workspace.id,
            RecentRecordAccess.user_id == auth.user.id,
        )
    )
    await db.commit()
    return MessageResponse(message="Recently accessed records cleared.")
