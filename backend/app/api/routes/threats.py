"""Threat Intelligence & IOC Management endpoints: search, filter, CRUD, export, and 3D graph."""

import csv
import io
import json
import math
import uuid
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy import case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_current_auth, get_db, require_role
from app.core.exceptions import BadRequestError, ResourceNotFoundError
from app.core.security import sanitize_csv_cell as _sanitize_csv_cell
from app.models.analyses import EmailAnalysis, FileAnalysis, LoginEvent, UrlAnalysis
from app.models.intelligence import IncidentIndicatorLink, SecurityIncident, ThreatIndicator
from app.schemas.auth import MessageResponse
from app.schemas.common import PaginationMeta
from app.schemas.threat_intel import (
    CorrelationRunResponse,
    ThreatBulkImportRequest,
    ThreatBulkImportResponse,
    ThreatGraphEdge,
    ThreatGraphNode,
    ThreatGraphResponse,
    ThreatIndicatorCreateRequest,
    ThreatIndicatorItem,
    ThreatIndicatorListResponse,
    ThreatIndicatorUpdateRequest,
    ThreatLookupMatch,
    ThreatLookupResponse,
)
from app.services.audit import record_audit_event
from app.services.auth_service import ensure_utc
from app.services.correlation import correlate_workspace_threats
from app.services.ioc_utils import infer_ioc_type, upsert_threat_indicator

router = APIRouter(prefix="/threats", tags=["Threat Intelligence & IOCs"])


def _ioc_to_schema(ind: ThreatIndicator) -> ThreatIndicatorItem:
    return ThreatIndicatorItem(
        id=ind.id,
        workspace_id=ind.workspace_id,
        ioc_type=ind.ioc_type,  # type: ignore[arg-type]
        ioc_value=ind.ioc_value,
        category=ind.category,
        severity=ind.severity,  # type: ignore[arg-type]
        confidence=round(float(ind.confidence), 2),
        source=ind.source,  # type: ignore[arg-type]
        is_confirmed_malicious=ind.is_confirmed_malicious,
        tags=list(ind.tags or []),
        notes=ind.notes,
        first_seen_at=ensure_utc(ind.first_seen_at),
        last_seen_at=ensure_utc(ind.last_seen_at),
    )


def _build_ioc_filters(
    workspace_id: uuid.UUID,
    *,
    q: str | None,
    ioc_type: str | None,
    severity: str | None,
    source: str | None,
    confirmed_only: bool,
    date_from: datetime | None,
    date_to: datetime | None,
) -> list:
    filters = [ThreatIndicator.workspace_id == workspace_id]
    if q and q.strip():
        needle = f"%{q.strip()}%"
        filters.append(
            or_(
                ThreatIndicator.ioc_value.ilike(needle),
                ThreatIndicator.category.ilike(needle),
                ThreatIndicator.notes.ilike(needle),
            )
        )
    if ioc_type:
        filters.append(ThreatIndicator.ioc_type == ioc_type)
    if severity:
        filters.append(ThreatIndicator.severity == severity)
    if source:
        filters.append(ThreatIndicator.source == source)
    if confirmed_only:
        filters.append(ThreatIndicator.is_confirmed_malicious.is_(True))
    if date_from is not None:
        filters.append(ThreatIndicator.last_seen_at >= ensure_utc(date_from))
    if date_to is not None:
        filters.append(ThreatIndicator.last_seen_at <= ensure_utc(date_to))
    return filters


@router.get(
    "",
    response_model=ThreatIndicatorListResponse,
    summary="Search, filter, and paginate workspace Threat Indicators (IOCs)",
)
async def list_threat_indicators(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    q: str | None = Query(default=None, max_length=256),
    ioc_type: Literal["url", "domain", "ip", "sha256", "email"] | None = Query(default=None),
    severity: Literal["low", "medium", "high", "critical"] | None = Query(default=None),
    source: Literal["ml_prediction", "static_heuristic", "external_intel", "manual_ioc"] | None = Query(default=None),
    confirmed_only: bool = Query(default=False),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    sort_by: Literal["last_seen_at", "severity", "confidence", "ioc_value"] = Query(
        default="last_seen_at"
    ),
    sort_dir: Literal["asc", "desc"] = Query(default="desc"),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ThreatIndicatorListResponse:
    """List IOCs strictly scoped to the active workspace."""
    filters = _build_ioc_filters(
        auth.workspace.id,
        q=q,
        ioc_type=ioc_type,
        severity=severity,
        source=source,
        confirmed_only=confirmed_only,
        date_from=date_from,
        date_to=date_to,
    )
    total_items = int((await db.scalar(select(func.count(ThreatIndicator.id)).where(*filters))) or 0)
    total_pages = math.ceil(total_items / page_size) if total_items > 0 else 0
    offset = (page - 1) * page_size

    severity_rank = case(
        (ThreatIndicator.severity == "critical", 4),
        (ThreatIndicator.severity == "high", 3),
        (ThreatIndicator.severity == "medium", 2),
        else_=1,
    )
    sort_column_map = {
        "last_seen_at": ThreatIndicator.last_seen_at,
        "severity": severity_rank,
        "confidence": ThreatIndicator.confidence,
        "ioc_value": ThreatIndicator.ioc_value,
    }
    order_expr = sort_column_map[sort_by]
    order_clause = order_expr.asc() if sort_dir == "asc" else order_expr.desc()

    rows = (
        await db.scalars(
            select(ThreatIndicator)
            .where(*filters)
            .order_by(order_clause, ThreatIndicator.last_seen_at.desc())
            .offset(offset)
            .limit(page_size)
        )
    ).all()

    return ThreatIndicatorListResponse(
        items=[_ioc_to_schema(r) for r in rows],
        pagination=PaginationMeta(
            page=page,
            page_size=page_size,
            total_items=total_items,
            total_pages=total_pages,
        ),
    )


@router.get(
    "/lookup",
    response_model=ThreatLookupResponse,
    summary="Cross-module investigation pivot lookup across IOCs, scans, logins, and incidents",
)
async def lookup_threat_context(
    q: str = Query(min_length=2, max_length=512),
    limit_per_module: int = Query(default=10, ge=1, le=50),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ThreatLookupResponse:
    """Search a domain, IP, URL, email, or SHA-256 across every active workspace table."""
    ws_id = auth.workspace.id
    cleaned = q.strip()
    if len(cleaned) < 2:
        raise BadRequestError("Lookup query must contain at least 2 characters.")
    needle = f"%{cleaned}%"

    matches: list[ThreatLookupMatch] = []
    counts: dict[str, int] = {
        "ioc": 0,
        "incident": 0,
        "url": 0,
        "file": 0,
        "email": 0,
        "login": 0,
    }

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
            ThreatLookupMatch(
                module="ioc",
                record_id=str(row.id),
                title=f"[{row.ioc_type.upper()}] {row.ioc_value}",
                subtitle=f"{row.category} · source={row.source}",
                severity_or_verdict="confirmed" if row.is_confirmed_malicious else row.severity,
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
            ThreatLookupMatch(
                module="incident",
                record_id=str(row.id),
                title=row.title,
                subtitle=f"status={row.status} · risk={row.risk_score}/100",
                severity_or_verdict=row.severity,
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
            ThreatLookupMatch(
                module="url",
                record_id=str(row.id),
                title=row.normalized_url[:140],
                subtitle=f"domain={row.registered_domain} · risk={row.risk_score}/100",
                severity_or_verdict=row.classification,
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
                ),
            )
            .order_by(FileAnalysis.created_at.desc())
            .limit(limit_per_module)
        )
    ).all()
    for row in file_rows:
        counts["file"] += 1
        matches.append(
            ThreatLookupMatch(
                module="file",
                record_id=str(row.id),
                title=row.sanitized_filename,
                subtitle=f"SHA-256 {row.sha256_hash[:16]}... · risk={row.risk_score}/100",
                severity_or_verdict=row.classification,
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
            ThreatLookupMatch(
                module="email",
                record_id=str(row.id),
                title=row.subject or row.sender_email or "Analyzed Message",
                subtitle=f"sender={row.sender_email or 'unknown'} · risk={row.risk_score}/100",
                severity_or_verdict=row.classification,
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
            ThreatLookupMatch(
                module="login",
                record_id=str(row.import_batch_id),
                title=f"{row.username} @ {row.source_ip}",
                subtitle=f"status={row.status} · anomaly_score={row.anomaly_score:.2f}",
                severity_or_verdict="anomalous" if row.is_anomalous else "normal",
                timestamp=ensure_utc(row.event_timestamp),
            )
        )

    matches.sort(key=lambda m: m.timestamp, reverse=True)
    return ThreatLookupResponse(
        query=cleaned,
        total_matches=len(matches),
        matches_by_module=counts,
        matches=matches,
    )


@router.post(
    "/import",
    response_model=ThreatBulkImportResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Bulk import and auto-classify Threat Indicators into the active workspace",
)
async def bulk_import_threat_indicators(
    payload: ThreatBulkImportRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("analyst")),
    db: AsyncSession = Depends(get_db),
) -> ThreatBulkImportResponse:
    """Import mixed IOC feeds (JSON items or newline/comma text) with auto-classification."""
    parsed_entries: list[tuple[str, str, str, str, list[str], str | None, bool]] = []

    for item in payload.items:
        val = item.ioc_value.strip()
        if not val:
            continue
        resolved_type = (
            infer_ioc_type(val) if item.ioc_type == "auto" else item.ioc_type
        )
        if resolved_type is None:
            parsed_entries.append(
                ("invalid", val, "", "", [], None, False)
            )
            continue
        parsed_entries.append(
            (
                resolved_type,
                val,
                (item.category or payload.default_category).strip(),
                item.severity or payload.default_severity,
                item.tags if item.tags is not None else payload.tags,
                item.notes.strip() if item.notes else None,
                payload.is_confirmed_malicious
                if item.is_confirmed_malicious is None
                else item.is_confirmed_malicious,
            )
        )

    if payload.raw_lines:
        for line in payload.raw_lines.splitlines():
            for token in line.replace(";", ",").split(","):
                val = token.strip()
                if not val or val.startswith("#"):
                    continue
                inferred = infer_ioc_type(val)
                if inferred is None:
                    parsed_entries.append(("invalid", val, "", "", [], None, False))
                    continue
                parsed_entries.append(
                    (
                        inferred,
                        val,
                        payload.default_category.strip(),
                        payload.default_severity,
                        payload.tags,
                        None,
                        payload.is_confirmed_malicious,
                    )
                )

    if not parsed_entries:
        raise BadRequestError("Provide at least one IOC item or raw indicator line to import.")

    imported: list[ThreatIndicator] = []
    skipped: list[str] = []
    seen_pairs: set[tuple[str, str]] = set()

    for ioc_type, val, category, severity, tags, notes, confirmed in parsed_entries[:200]:
        if ioc_type == "invalid":
            skipped.append(val[:120])
            continue
        key = (ioc_type, val)
        if key in seen_pairs:
            continue
        seen_pairs.add(key)

        ind = await upsert_threat_indicator(
            db,
            workspace_id=auth.workspace.id,
            user_id=auth.user.id,
            ioc_type=ioc_type,
            ioc_value=val,
            category=category,
            severity=severity,
            confidence=0.92 if confirmed else payload.default_confidence,
            source="manual_ioc",
            is_confirmed_malicious=confirmed,
            tags=[t.strip()[:32] for t in tags if t.strip()],
            notes=notes,
        )
        imported.append(ind)

    if payload.run_correlation and imported:
        await correlate_workspace_threats(
            db,
            workspace_id=auth.workspace.id,
            actor_user_id=auth.user.id,
        )

    await record_audit_event(
        db,
        action="ioc.bulk_imported",
        resource_type="threat_indicator",
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={
            "imported_count": len(imported),
            "skipped_count": len(skipped),
        },
    )
    await db.commit()
    for ind in imported:
        await db.refresh(ind)

    return ThreatBulkImportResponse(
        imported_count=len(imported),
        skipped_count=len(skipped),
        skipped_values=skipped[:25],
        indicators=[_ioc_to_schema(ind) for ind in imported],
    )


@router.post(
    "",
    response_model=ThreatIndicatorItem,
    status_code=status.HTTP_201_CREATED,
    summary="Add or update a manual Threat Indicator (IOC)",
)
async def create_threat_indicator(
    payload: ThreatIndicatorCreateRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("analyst")),
    db: AsyncSession = Depends(get_db),
) -> ThreatIndicatorItem:
    """Create or merge a manual IOC inside the active workspace."""
    indicator = await upsert_threat_indicator(
        db,
        workspace_id=auth.workspace.id,
        user_id=auth.user.id,
        ioc_type=payload.ioc_type,
        ioc_value=payload.ioc_value.strip(),
        category=payload.category.strip(),
        severity=payload.severity,
        confidence=payload.confidence,
        source="manual_ioc",
        is_confirmed_malicious=payload.is_confirmed_malicious,
        tags=[t.strip()[:32] for t in payload.tags if t.strip()],
        notes=payload.notes.strip() if payload.notes else None,
    )
    await record_audit_event(
        db,
        action="ioc.created",
        resource_type="threat_indicator",
        resource_id=str(indicator.id),
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={"ioc_type": payload.ioc_type, "severity": payload.severity},
    )
    await db.commit()
    await db.refresh(indicator)
    return _ioc_to_schema(indicator)


@router.patch(
    "/{indicator_id}",
    response_model=ThreatIndicatorItem,
    summary="Update severity, confirmation status, tags, or notes on an IOC",
)
async def update_threat_indicator(
    indicator_id: uuid.UUID,
    payload: ThreatIndicatorUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("analyst")),
    db: AsyncSession = Depends(get_db),
) -> ThreatIndicatorItem:
    """Update mutable metadata on a workspace ThreatIndicator."""
    indicator = await db.scalar(
        select(ThreatIndicator).where(
            ThreatIndicator.id == indicator_id,
            ThreatIndicator.workspace_id == auth.workspace.id,
        )
    )
    if indicator is None:
        raise ResourceNotFoundError("Threat indicator not found.")

    if payload.severity is not None:
        indicator.severity = payload.severity
    if payload.confidence is not None:
        indicator.confidence = round(payload.confidence, 2)
    if payload.is_confirmed_malicious is not None:
        indicator.is_confirmed_malicious = payload.is_confirmed_malicious
    if payload.tags is not None:
        indicator.tags = sorted({t.strip()[:32] for t in payload.tags if t.strip()})
    if payload.notes is not None:
        indicator.notes = payload.notes.strip() or None

    await record_audit_event(
        db,
        action="ioc.updated",
        resource_type="threat_indicator",
        resource_id=str(indicator.id),
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={"severity": indicator.severity, "confirmed": indicator.is_confirmed_malicious},
    )
    await db.commit()
    await db.refresh(indicator)
    return _ioc_to_schema(indicator)


@router.delete(
    "/{indicator_id}",
    response_model=MessageResponse,
    summary="Delete a Threat Indicator from the workspace (admin/owner only)",
)
async def delete_threat_indicator(
    indicator_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Remove an IOC from the active workspace."""
    indicator = await db.scalar(
        select(ThreatIndicator).where(
            ThreatIndicator.id == indicator_id,
            ThreatIndicator.workspace_id == auth.workspace.id,
        )
    )
    if indicator is None:
        raise ResourceNotFoundError("Threat indicator not found.")

    await db.delete(indicator)
    await record_audit_event(
        db,
        action="ioc.deleted",
        resource_type="threat_indicator",
        resource_id=str(indicator_id),
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
    )
    await db.commit()
    return MessageResponse(message="Threat indicator deleted.")


@router.get(
    "/export",
    summary="Export filtered workspace Threat Indicators as CSV or JSON",
)
async def export_threat_indicators(
    request: Request,
    export_format: Literal["csv", "json"] = Query(default="csv", alias="format"),
    q: str | None = Query(default=None, max_length=256),
    ioc_type: Literal["url", "domain", "ip", "sha256", "email"] | None = Query(default=None),
    severity: Literal["low", "medium", "high", "critical"] | None = Query(default=None),
    source: Literal["ml_prediction", "static_heuristic", "external_intel", "manual_ioc"] | None = Query(default=None),
    confirmed_only: bool = Query(default=False),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Export workspace IOCs safely with CSV formula neutralization and audit logging."""
    filters = _build_ioc_filters(
        auth.workspace.id,
        q=q,
        ioc_type=ioc_type,
        severity=severity,
        source=source,
        confirmed_only=confirmed_only,
        date_from=date_from,
        date_to=date_to,
    )
    rows = (
        await db.scalars(
            select(ThreatIndicator)
            .where(*filters)
            .order_by(ThreatIndicator.last_seen_at.desc())
            .limit(5000)
        )
    ).all()

    await record_audit_event(
        db,
        action="ioc.exported",
        resource_type="threat_indicator",
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={"format": export_format, "count": len(rows)},
    )
    await db.commit()

    if export_format == "json":
        payload = [_ioc_to_schema(r).model_dump(mode="json") for r in rows]
        return Response(
            content=json.dumps({"indicators": payload, "count": len(payload)}, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="shadowtrace-iocs.json"'},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "id",
            "ioc_type",
            "ioc_value",
            "category",
            "severity",
            "confidence",
            "source",
            "is_confirmed_malicious",
            "tags",
            "notes",
            "first_seen_at",
            "last_seen_at",
        ]
    )
    for row in rows:
        writer.writerow(
            [
                str(row.id),
                _sanitize_csv_cell(row.ioc_type),
                _sanitize_csv_cell(row.ioc_value),
                _sanitize_csv_cell(row.category),
                _sanitize_csv_cell(row.severity),
                round(float(row.confidence), 2),
                _sanitize_csv_cell(row.source),
                row.is_confirmed_malicious,
                _sanitize_csv_cell(";".join(row.tags or [])),
                _sanitize_csv_cell(row.notes or ""),
                ensure_utc(row.first_seen_at).isoformat(),
                ensure_utc(row.last_seen_at).isoformat(),
            ]
        )

    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="shadowtrace-iocs.csv"'},
    )


@router.get(
    "/graph",
    response_model=ThreatGraphResponse,
    summary="Retrieve 3D threat relationship topology graph for incidents and IOCs",
)
async def get_threat_graph(
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ThreatGraphResponse:
    """Build node/edge topology linking workspace, SecurityIncidents, IOCs, and modules."""
    ws = auth.workspace
    nodes: list[ThreatGraphNode] = [
        ThreatGraphNode(
            id=f"ws:{ws.id}",
            label=ws.name,
            node_type="workspace",
            subtype=ws.account_type,
            severity="info",
            risk_score=ws.posture_score,
        )
    ]
    edges: list[ThreatGraphEdge] = []
    seen_nodes = {f"ws:{ws.id}"}

    incidents = (
        await db.scalars(
            select(SecurityIncident)
            .where(SecurityIncident.workspace_id == ws.id)
            .order_by(SecurityIncident.created_at.desc())
            .limit(20)
        )
    ).all()

    iocs = (
        await db.scalars(
            select(ThreatIndicator)
            .where(ThreatIndicator.workspace_id == ws.id)
            .order_by(ThreatIndicator.last_seen_at.desc())
            .limit(40)
        )
    ).all()

    links = (
        await db.scalars(
            select(IncidentIndicatorLink).where(
                IncidentIndicatorLink.incident_id.in_([inc.id for inc in incidents])
            )
        )
    ).all() if incidents else []

    for inc in incidents:
        nid = f"inc:{inc.id}"
        if nid not in seen_nodes:
            seen_nodes.add(nid)
            nodes.append(
                ThreatGraphNode(
                    id=nid,
                    label=inc.title[:48],
                    node_type="incident",
                    subtype=inc.status,
                    severity=inc.severity,  # type: ignore[arg-type]
                    risk_score=inc.risk_score,
                )
            )
            edges.append(ThreatGraphEdge(source=f"ws:{ws.id}", target=nid, relation="incident"))

    for ioc in iocs:
        nid = f"ioc:{ioc.id}"
        if nid not in seen_nodes:
            seen_nodes.add(nid)
            nodes.append(
                ThreatGraphNode(
                    id=nid,
                    label=ioc.ioc_value[:48],
                    node_type="ioc",
                    subtype=ioc.ioc_type,
                    severity=ioc.severity,  # type: ignore[arg-type]
                    risk_score=round(float(ioc.confidence) * 100),
                )
            )
        mod_id = f"mod:{ioc.source}"
        if mod_id not in seen_nodes:
            seen_nodes.add(mod_id)
            nodes.append(
                ThreatGraphNode(
                    id=mod_id,
                    label=ioc.source.replace("_", " ").title(),
                    node_type="module",
                    subtype=ioc.source,
                    severity="info",
                )
            )
        edges.append(ThreatGraphEdge(source=mod_id, target=nid, relation="detected_by"))

    linked_iocs = set()
    for link in links:
        inc_node = f"inc:{link.incident_id}"
        ioc_node = f"ioc:{link.indicator_id}"
        if inc_node in seen_nodes and ioc_node in seen_nodes:
            edges.append(ThreatGraphEdge(source=inc_node, target=ioc_node, relation="correlated_ioc"))
            linked_iocs.add(ioc_node)

    for ioc in iocs:
        ioc_node = f"ioc:{ioc.id}"
        if ioc_node not in linked_iocs:
            edges.append(ThreatGraphEdge(source=f"ws:{ws.id}", target=ioc_node, relation="workspace_ioc"))

    return ThreatGraphResponse(nodes=nodes, edges=edges)


@router.post(
    "/correlate",
    response_model=CorrelationRunResponse,
    summary="Trigger cross-module threat correlation for the active workspace",
)
async def trigger_correlation(
    request: Request,
    auth: AuthContext = Depends(require_role("analyst")),
    db: AsyncSession = Depends(get_db),
) -> CorrelationRunResponse:
    """Run Threat Correlation Engine across all workspace telemetry."""
    summary = await correlate_workspace_threats(
        db,
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
    )
    await record_audit_event(
        db,
        action="threats.correlate",
        resource_type="workspace",
        resource_id=str(auth.workspace.id),
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={
            "incidents_created": summary.incidents_created,
            "incidents_updated": summary.incidents_updated,
            "posture_score": summary.posture_score,
        },
    )
    await db.commit()
    return CorrelationRunResponse(
        incidents_created=summary.incidents_created,
        incidents_updated=summary.incidents_updated,
        links_created=summary.links_created,
        notifications_created=summary.notifications_created,
        posture_score=summary.posture_score,
    )
