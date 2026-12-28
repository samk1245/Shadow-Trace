"""Security Incident management and ReportLab PDF export endpoints."""

import math
import uuid
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy import case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_current_auth, get_db, require_role
from app.core.exceptions import ResourceNotFoundError
from app.models.analyses import EmailAnalysis, FileAnalysis, LoginEvent, UrlAnalysis
from app.models.intelligence import IncidentIndicatorLink, SecurityIncident, ThreatIndicator
from app.schemas.common import PaginationMeta
from app.schemas.incidents_reports import (
    IncidentCreateRequest,
    IncidentLinkedIoc,
    IncidentLinkIocsRequest,
    IncidentListResponse,
    IncidentUpdateRequest,
    ReportListResponse,
    ReportSummaryItem,
    SecurityIncidentDetail,
    SecurityIncidentItem,
)
from app.services.audit import record_audit_event
from app.services.auth_service import ensure_utc
from app.services.correlation import recompute_workspace_posture_score
from app.services.pdf_reporter import generate_incident_pdf_bytes, generate_workspace_pdf_bytes

router = APIRouter(tags=["Incidents & PDF Reports"])


async def _fetch_linked_iocs(
    db: AsyncSession,
    incident_id: uuid.UUID,
) -> list[IncidentLinkedIoc]:
    rows = (
        await db.execute(
            select(IncidentIndicatorLink, ThreatIndicator)
            .join(ThreatIndicator, IncidentIndicatorLink.indicator_id == ThreatIndicator.id)
            .where(IncidentIndicatorLink.incident_id == incident_id)
        )
    ).all()
    return [
        IncidentLinkedIoc(
            indicator_id=ind.id,
            ioc_type=ind.ioc_type,
            ioc_value=ind.ioc_value,
            severity=ind.severity,
            is_confirmed_malicious=ind.is_confirmed_malicious,
            link_reason=link.link_reason,
        )
        for link, ind in rows
    ]


def _incident_item(inc: SecurityIncident, linked_count: int) -> SecurityIncidentItem:
    return SecurityIncidentItem(
        id=inc.id,
        workspace_id=inc.workspace_id,
        title=inc.title,
        description=inc.description,
        severity=inc.severity,  # type: ignore[arg-type]
        status=inc.status,  # type: ignore[arg-type]
        correlation_key=inc.correlation_key,
        risk_score=inc.risk_score,
        linked_ioc_count=linked_count,
        recommendations=list(inc.recommendations or []),
        created_at=ensure_utc(inc.created_at),
        updated_at=ensure_utc(inc.updated_at),
        resolved_at=ensure_utc(inc.resolved_at) if inc.resolved_at else None,
    )


@router.get(
    "/incidents",
    response_model=IncidentListResponse,
    summary="List security incidents in the active workspace",
)
async def list_incidents(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=15, ge=1, le=100),
    incident_status: Literal["open", "investigating", "mitigated", "closed"] | None = Query(
        default=None, alias="status"
    ),
    severity: Literal["low", "medium", "high", "critical"] | None = Query(default=None),
    q: str | None = Query(default=None, max_length=256),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    sort_by: Literal["created_at", "risk_score", "severity"] = Query(default="created_at"),
    sort_dir: Literal["asc", "desc"] = Query(default="desc"),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> IncidentListResponse:
    """Return paginated correlated or manual SecurityIncidents for the active workspace."""
    filters = [SecurityIncident.workspace_id == auth.workspace.id]
    if incident_status is not None:
        filters.append(SecurityIncident.status == incident_status)
    if severity is not None:
        filters.append(SecurityIncident.severity == severity)
    if q and q.strip():
        needle = f"%{q.strip()}%"
        filters.append(
            or_(
                SecurityIncident.title.ilike(needle),
                SecurityIncident.description.ilike(needle),
            )
        )
    if date_from is not None:
        filters.append(SecurityIncident.created_at >= ensure_utc(date_from))
    if date_to is not None:
        filters.append(SecurityIncident.created_at <= ensure_utc(date_to))

    total_items = int((await db.scalar(select(func.count(SecurityIncident.id)).where(*filters))) or 0)
    total_pages = math.ceil(total_items / page_size) if total_items > 0 else 0
    offset = (page - 1) * page_size

    severity_rank = case(
        (SecurityIncident.severity == "critical", 4),
        (SecurityIncident.severity == "high", 3),
        (SecurityIncident.severity == "medium", 2),
        else_=1,
    )
    sort_column_map = {
        "created_at": SecurityIncident.created_at,
        "risk_score": SecurityIncident.risk_score,
        "severity": severity_rank,
    }
    order_expr = sort_column_map[sort_by]
    order_clause = order_expr.asc() if sort_dir == "asc" else order_expr.desc()

    rows = (
        await db.scalars(
            select(SecurityIncident)
            .where(*filters)
            .order_by(order_clause, SecurityIncident.created_at.desc())
            .offset(offset)
            .limit(page_size)
        )
    ).all()

    link_counts: dict[uuid.UUID, int] = {}
    if rows:
        links = (
            await db.scalars(
                select(IncidentIndicatorLink).where(
                    IncidentIndicatorLink.incident_id.in_([r.id for r in rows])
                )
            )
        ).all()
        for link in links:
            link_counts[link.incident_id] = link_counts.get(link.incident_id, 0) + 1

    return IncidentListResponse(
        items=[_incident_item(r, link_counts.get(r.id, 0)) for r in rows],
        pagination=PaginationMeta(
            page=page,
            page_size=page_size,
            total_items=total_items,
            total_pages=total_pages,
        ),
    )


@router.post(
    "/incidents",
    response_model=SecurityIncidentDetail,
    status_code=status.HTTP_201_CREATED,
    summary="Create a security incident and optionally link IOCs",
)
async def create_incident(
    payload: IncidentCreateRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("analyst")),
    db: AsyncSession = Depends(get_db),
) -> SecurityIncidentDetail:
    """Create a manual SecurityIncident inside the active workspace."""
    inc = SecurityIncident(
        workspace_id=auth.workspace.id,
        owner_user_id=auth.user.id,
        title=payload.title.strip(),
        description=payload.description.strip(),
        severity=payload.severity,
        status="open",
        correlation_key=f"manual:{uuid.uuid4().hex[:12]}",
        risk_score=payload.risk_score,
        evidence={"created_by": auth.user.email},
        recommendations=[r.strip() for r in payload.recommendations if r.strip()],
    )
    db.add(inc)
    await db.flush()

    if payload.indicator_ids:
        valid_iocs = (
            await db.scalars(
                select(ThreatIndicator).where(
                    ThreatIndicator.workspace_id == auth.workspace.id,
                    ThreatIndicator.id.in_(payload.indicator_ids),
                )
            )
        ).all()
        for ioc in valid_iocs:
            db.add(
                IncidentIndicatorLink(
                    incident_id=inc.id,
                    indicator_id=ioc.id,
                    link_reason="Manually linked during incident creation",
                )
            )

    await recompute_workspace_posture_score(db, auth.workspace.id)
    await record_audit_event(
        db,
        action="incident.created",
        resource_type="security_incident",
        resource_id=str(inc.id),
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={"severity": inc.severity, "risk_score": inc.risk_score},
    )
    await db.commit()
    await db.refresh(inc)
    linked = await _fetch_linked_iocs(db, inc.id)
    return SecurityIncidentDetail(
        **_incident_item(inc, len(linked)).model_dump(),
        evidence=inc.evidence or {},
        linked_iocs=linked,
    )


@router.get(
    "/incidents/{incident_id}",
    response_model=SecurityIncidentDetail,
    summary="Retrieve full details and linked IOCs for a security incident",
)
async def get_incident_detail(
    incident_id: uuid.UUID,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> SecurityIncidentDetail:
    """Fetch a workspace-scoped incident with evidence and correlated IOCs."""
    inc = await db.scalar(
        select(SecurityIncident).where(
            SecurityIncident.id == incident_id,
            SecurityIncident.workspace_id == auth.workspace.id,
        )
    )
    if inc is None:
        raise ResourceNotFoundError("Security incident not found.")

    linked = await _fetch_linked_iocs(db, inc.id)
    return SecurityIncidentDetail(
        **_incident_item(inc, len(linked)).model_dump(),
        evidence=inc.evidence or {},
        linked_iocs=linked,
    )


@router.patch(
    "/incidents/{incident_id}",
    response_model=SecurityIncidentDetail,
    summary="Update triage status, severity, or recommendations on an incident",
)
async def update_incident(
    incident_id: uuid.UUID,
    payload: IncidentUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("analyst")),
    db: AsyncSession = Depends(get_db),
) -> SecurityIncidentDetail:
    """Update incident lifecycle state and recompute workspace Security Posture Score."""
    inc = await db.scalar(
        select(SecurityIncident).where(
            SecurityIncident.id == incident_id,
            SecurityIncident.workspace_id == auth.workspace.id,
        )
    )
    if inc is None:
        raise ResourceNotFoundError("Security incident not found.")

    if payload.status is not None:
        inc.status = payload.status
        if payload.status in {"mitigated", "closed"}:
            inc.resolved_at = datetime.now(UTC)
        else:
            inc.resolved_at = None
    if payload.severity is not None:
        inc.severity = payload.severity
    if payload.description is not None:
        inc.description = payload.description.strip()
    if payload.recommendations is not None:
        inc.recommendations = [r.strip() for r in payload.recommendations if r.strip()]

    await recompute_workspace_posture_score(db, auth.workspace.id)
    await record_audit_event(
        db,
        action="incident.updated",
        resource_type="security_incident",
        resource_id=str(inc.id),
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={"status": inc.status, "severity": inc.severity},
    )
    await db.commit()
    await db.refresh(inc)
    linked = await _fetch_linked_iocs(db, inc.id)
    return SecurityIncidentDetail(
        **_incident_item(inc, len(linked)).model_dump(),
        evidence=inc.evidence or {},
        linked_iocs=linked,
    )


@router.post(
    "/incidents/{incident_id}/iocs",
    response_model=SecurityIncidentDetail,
    summary="Link existing workspace Threat Indicators (IOCs) to an incident",
)
async def link_incident_iocs(
    incident_id: uuid.UUID,
    payload: IncidentLinkIocsRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("analyst")),
    db: AsyncSession = Depends(get_db),
) -> SecurityIncidentDetail:
    """Attach workspace-scoped IOCs to a SecurityIncident during triage."""
    inc = await db.scalar(
        select(SecurityIncident).where(
            SecurityIncident.id == incident_id,
            SecurityIncident.workspace_id == auth.workspace.id,
        )
    )
    if inc is None:
        raise ResourceNotFoundError("Security incident not found.")

    valid_iocs = (
        await db.scalars(
            select(ThreatIndicator).where(
                ThreatIndicator.workspace_id == auth.workspace.id,
                ThreatIndicator.id.in_(payload.indicator_ids),
            )
        )
    ).all()
    if not valid_iocs:
        raise ResourceNotFoundError("No matching workspace threat indicators found to link.")

    added = 0
    for ioc in valid_iocs:
        exists = await db.scalar(
            select(IncidentIndicatorLink).where(
                IncidentIndicatorLink.incident_id == inc.id,
                IncidentIndicatorLink.indicator_id == ioc.id,
            )
        )
        if exists is None:
            db.add(
                IncidentIndicatorLink(
                    incident_id=inc.id,
                    indicator_id=ioc.id,
                    link_reason=payload.link_reason.strip(),
                )
            )
            added += 1

    await record_audit_event(
        db,
        action="incident.ioc_linked",
        resource_type="security_incident",
        resource_id=str(inc.id),
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={"linked_added": added, "requested": len(payload.indicator_ids)},
    )
    await db.commit()
    await db.refresh(inc)
    linked = await _fetch_linked_iocs(db, inc.id)
    return SecurityIncidentDetail(
        **_incident_item(inc, len(linked)).model_dump(),
        evidence=inc.evidence or {},
        linked_iocs=linked,
    )


@router.delete(
    "/incidents/{incident_id}/iocs/{indicator_id}",
    response_model=SecurityIncidentDetail,
    summary="Unlink a Threat Indicator from a security incident",
)
async def unlink_incident_ioc(
    incident_id: uuid.UUID,
    indicator_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(require_role("analyst")),
    db: AsyncSession = Depends(get_db),
) -> SecurityIncidentDetail:
    """Remove an IOC association from a workspace SecurityIncident."""
    inc = await db.scalar(
        select(SecurityIncident).where(
            SecurityIncident.id == incident_id,
            SecurityIncident.workspace_id == auth.workspace.id,
        )
    )
    if inc is None:
        raise ResourceNotFoundError("Security incident not found.")

    link = await db.scalar(
        select(IncidentIndicatorLink).where(
            IncidentIndicatorLink.incident_id == inc.id,
            IncidentIndicatorLink.indicator_id == indicator_id,
        )
    )
    if link is None:
        raise ResourceNotFoundError("IOC link not found on this incident.")

    await db.delete(link)
    await record_audit_event(
        db,
        action="incident.ioc_unlinked",
        resource_type="security_incident",
        resource_id=str(inc.id),
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={"indicator_id": str(indicator_id)},
    )
    await db.commit()
    await db.refresh(inc)
    linked = await _fetch_linked_iocs(db, inc.id)
    return SecurityIncidentDetail(
        **_incident_item(inc, len(linked)).model_dump(),
        evidence=inc.evidence or {},
        linked_iocs=linked,
    )


@router.get(
    "/reports",
    response_model=ReportListResponse,
    summary="List downloadable PDF incident investigation reports for the workspace",
)
async def list_reports(
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> ReportListResponse:
    """List workspace incidents ready for ReportLab PDF brief generation."""
    incidents = (
        await db.scalars(
            select(SecurityIncident)
            .where(SecurityIncident.workspace_id == auth.workspace.id)
            .order_by(SecurityIncident.created_at.desc())
            .limit(50)
        )
    ).all()

    link_counts: dict[uuid.UUID, int] = {}
    if incidents:
        links = (
            await db.scalars(
                select(IncidentIndicatorLink).where(
                    IncidentIndicatorLink.incident_id.in_([i.id for i in incidents])
                )
            )
        ).all()
        for link in links:
            link_counts[link.incident_id] = link_counts.get(link.incident_id, 0) + 1

    return ReportListResponse(
        reports=[
            ReportSummaryItem(
                incident_id=inc.id,
                title=inc.title,
                severity=inc.severity,  # type: ignore[arg-type]
                status=inc.status,  # type: ignore[arg-type]
                risk_score=inc.risk_score,
                linked_ioc_count=link_counts.get(inc.id, 0),
                pdf_download_path=f"/api/reports/{inc.id}/pdf",
                created_at=ensure_utc(inc.created_at),
                updated_at=ensure_utc(inc.updated_at),
            )
            for inc in incidents
        ]
    )


@router.get(
    "/reports/workspace/pdf",
    summary="Generate and download a sanitized Executive Workspace Security Posture PDF",
)
async def download_workspace_pdf(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Render and stream an executive PDF posture and threat summary for the workspace."""
    ws_id = auth.workspace.id
    posture_score, posture_grade, posture_factors = await recompute_workspace_posture_score(
        db, ws_id
    )

    url_count = int((await db.scalar(select(func.count(UrlAnalysis.id)).where(UrlAnalysis.workspace_id == ws_id))) or 0)
    file_count = int((await db.scalar(select(func.count(FileAnalysis.id)).where(FileAnalysis.workspace_id == ws_id))) or 0)
    email_count = int((await db.scalar(select(func.count(EmailAnalysis.id)).where(EmailAnalysis.workspace_id == ws_id))) or 0)
    login_count = int((await db.scalar(select(func.count(LoginEvent.id)).where(LoginEvent.workspace_id == ws_id))) or 0)
    anom_count = int(
        (
            await db.scalar(
                select(func.count(LoginEvent.id)).where(
                    LoginEvent.workspace_id == ws_id,
                    LoginEvent.is_anomalous.is_(True),
                )
            )
        )
        or 0
    )

    incidents = (
        await db.scalars(
            select(SecurityIncident)
            .where(SecurityIncident.workspace_id == ws_id)
            .order_by(SecurityIncident.risk_score.desc(), SecurityIncident.created_at.desc())
            .limit(25)
        )
    ).all()
    top_iocs = (
        await db.scalars(
            select(ThreatIndicator)
            .where(ThreatIndicator.workspace_id == ws_id)
            .order_by(ThreatIndicator.is_confirmed_malicious.desc(), ThreatIndicator.confidence.desc())
            .limit(30)
        )
    ).all()

    total_iocs = int(
        (await db.scalar(select(func.count(ThreatIndicator.id)).where(ThreatIndicator.workspace_id == ws_id)))
        or 0
    )
    open_incidents = sum(1 for i in incidents if i.status in {"open", "investigating"})

    pdf_bytes = generate_workspace_pdf_bytes(
        workspace=auth.workspace,
        posture_score=posture_score,
        posture_grade=posture_grade,
        posture_factors=posture_factors,
        scan_counts={
            "url_scans": url_count,
            "file_scans": file_count,
            "email_scans": email_count,
            "login_events": login_count,
            "anomalous_logins": anom_count,
            "total_iocs": total_iocs,
            "open_incidents": open_incidents,
        },
        incidents=incidents,
        top_iocs=top_iocs,
        generated_by_email=auth.user.email,
    )

    await record_audit_event(
        db,
        action="report.workspace_pdf_exported",
        resource_type="workspace",
        resource_id=str(ws_id),
        workspace_id=ws_id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={"bytes": len(pdf_bytes), "posture_score": posture_score},
    )
    await db.commit()

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": 'attachment; filename="shadowtrace-workspace-posture.pdf"'
        },
    )


@router.get(
    "/reports/{incident_id}/pdf",
    summary="Generate and download a sanitized ReportLab PDF report for an incident",
)
async def download_incident_pdf(
    incident_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Render and stream a PDF security incident report scoped to the active workspace."""
    inc = await db.scalar(
        select(SecurityIncident).where(
            SecurityIncident.id == incident_id,
            SecurityIncident.workspace_id == auth.workspace.id,
        )
    )
    if inc is None:
        raise ResourceNotFoundError("Incident report not found.")

    linked = await _fetch_linked_iocs(db, inc.id)
    pdf_bytes = generate_incident_pdf_bytes(
        workspace=auth.workspace,
        incident=inc,
        linked_iocs=linked,
        generated_by_email=auth.user.email,
    )

    await record_audit_event(
        db,
        action="report.pdf_exported",
        resource_type="security_incident",
        resource_id=str(inc.id),
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={"bytes": len(pdf_bytes), "linked_iocs": len(linked)},
    )
    await db.commit()

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="shadowtrace-incident-{str(inc.id)[:8]}.pdf"'
        },
    )
