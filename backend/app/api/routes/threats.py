"""Threat Intelligence & IOC Management endpoints: search, filter, CRUD, export, and 3D graph."""

import csv
import io
import json
import math
import uuid
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_current_auth, get_db, require_role
from app.core.exceptions import ResourceNotFoundError
from app.models.intelligence import IncidentIndicatorLink, SecurityIncident, ThreatIndicator
from app.schemas.auth import MessageResponse
from app.schemas.common import PaginationMeta
from app.schemas.threat_intel import (
    CorrelationRunResponse,
    ThreatGraphEdge,
    ThreatGraphNode,
    ThreatGraphResponse,
    ThreatIndicatorCreateRequest,
    ThreatIndicatorItem,
    ThreatIndicatorListResponse,
    ThreatIndicatorUpdateRequest,
)
from app.services.audit import record_audit_event
from app.services.auth_service import ensure_utc
from app.services.correlation import correlate_workspace_threats
from app.services.ioc_utils import upsert_threat_indicator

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


def _sanitize_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula injection (=, +, -, @, tab, CR) on CSV export."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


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

    rows = (
        await db.scalars(
            select(ThreatIndicator)
            .where(*filters)
            .order_by(ThreatIndicator.last_seen_at.desc())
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
    confirmed_only: bool = Query(default=False),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Export workspace IOCs safely with CSV formula neutralization and audit logging."""
    filters = _build_ioc_filters(
        auth.workspace.id,
        q=q,
        ioc_type=ioc_type,
        severity=severity,
        source=None,
        confirmed_only=confirmed_only,
        date_from=None,
        date_to=None,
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
