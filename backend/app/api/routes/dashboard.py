"""Dashboard Overview endpoint computing live telemetry, posture score, trends, and ML status."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_current_auth, get_db
from app.models.analyses import EmailAnalysis, FileAnalysis, LoginEvent, UrlAnalysis
from app.models.governance import Notification
from app.models.intelligence import SecurityIncident, ThreatIndicator
from app.schemas.threat_intel import (
    ActivityTrendPoint,
    ClassificationBreakdown,
    DashboardIncidentPreview,
    DashboardModuleCounts,
    DashboardOverviewResponse,
    SeverityBreakdown,
    ThreatIndicatorItem,
)
from app.services.auth_service import ensure_utc
from app.services.correlation import recompute_workspace_posture_score
from app.services.ml_inference import get_ml_models_telemetry

router = APIRouter(prefix="/dashboard", tags=["Dashboard Overview"])


@router.get(
    "/overview",
    response_model=DashboardOverviewResponse,
    summary="Retrieve live workspace security posture score, KPI totals, and activity trends",
)
async def get_dashboard_overview(
    days: int = Query(default=14, ge=7, le=30),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> DashboardOverviewResponse:
    """Aggregate live telemetry from database tables strictly scoped to the active workspace."""
    ws_id = auth.workspace.id
    posture_score, posture_grade, posture_factors = await recompute_workspace_posture_score(
        db, ws_id
    )
    await db.commit()

    url_rows = (
        await db.scalars(
            select(UrlAnalysis)
            .where(UrlAnalysis.workspace_id == ws_id)
            .order_by(UrlAnalysis.created_at.desc())
        )
    ).all()
    file_rows = (
        await db.scalars(
            select(FileAnalysis)
            .where(FileAnalysis.workspace_id == ws_id)
            .order_by(FileAnalysis.created_at.desc())
        )
    ).all()
    email_rows = (
        await db.scalars(
            select(EmailAnalysis)
            .where(EmailAnalysis.workspace_id == ws_id)
            .order_by(EmailAnalysis.created_at.desc())
        )
    ).all()
    login_rows = (
        await db.scalars(
            select(LoginEvent)
            .where(LoginEvent.workspace_id == ws_id)
            .order_by(LoginEvent.created_at.desc())
        )
    ).all()
    ioc_rows = (
        await db.scalars(
            select(ThreatIndicator)
            .where(ThreatIndicator.workspace_id == ws_id)
            .order_by(ThreatIndicator.last_seen_at.desc())
        )
    ).all()
    incident_rows = (
        await db.scalars(
            select(SecurityIncident)
            .where(SecurityIncident.workspace_id == ws_id)
            .order_by(SecurityIncident.created_at.desc())
        )
    ).all()
    unread_notifs = (
        await db.scalars(
            select(Notification).where(
                Notification.workspace_id == ws_id,
                Notification.user_id == auth.user.id,
                Notification.is_read.is_(False),
            )
        )
    ).all()

    all_scans = [*url_rows, *file_rows, *email_rows]
    cls_counts = ClassificationBreakdown(
        benign=sum(1 for x in all_scans if x.classification == "benign"),
        suspicious=sum(1 for x in all_scans if x.classification == "suspicious"),
        malicious=sum(1 for x in all_scans if x.classification == "malicious"),
    )

    sev_counts = SeverityBreakdown(
        low=sum(1 for i in ioc_rows if i.severity == "low"),
        medium=sum(1 for i in ioc_rows if i.severity == "medium"),
        high=sum(1 for i in ioc_rows if i.severity == "high"),
        critical=sum(1 for i in ioc_rows if i.severity == "critical"),
    )

    today = datetime.now(UTC).date()
    day_list = [(today - timedelta(days=offset)) for offset in range(days - 1, -1, -1)]
    trend_map: dict[str, dict[str, int]] = {
        d.isoformat(): {"url": 0, "file": 0, "email": 0, "login_anomalies": 0}
        for d in day_list
    }
    for item in url_rows:
        key = ensure_utc(item.created_at).date().isoformat()
        if key in trend_map:
            trend_map[key]["url"] += 1
    for item in file_rows:
        key = ensure_utc(item.created_at).date().isoformat()
        if key in trend_map:
            trend_map[key]["file"] += 1
    for item in email_rows:
        key = ensure_utc(item.created_at).date().isoformat()
        if key in trend_map:
            trend_map[key]["email"] += 1
    for item in login_rows:
        if item.is_anomalous:
            key = ensure_utc(item.created_at).date().isoformat()
            if key in trend_map:
                trend_map[key]["login_anomalies"] += 1

    activity_trend = [
        ActivityTrendPoint(date=d.isoformat(), **trend_map[d.isoformat()]) for d in day_list
    ]

    return DashboardOverviewResponse(
        workspace_id=ws_id,
        posture_score=posture_score,
        posture_grade=posture_grade,  # type: ignore[arg-type]
        posture_factors=posture_factors,
        module_counts=DashboardModuleCounts(
            url_scans=len(url_rows),
            file_scans=len(file_rows),
            email_scans=len(email_rows),
            login_events=len(login_rows),
            anomalous_logins=sum(1 for ev in login_rows if ev.is_anomalous),
            total_iocs=len(ioc_rows),
            confirmed_malicious_iocs=sum(1 for i in ioc_rows if i.is_confirmed_malicious),
            open_incidents=sum(
                1 for inc in incident_rows if inc.status in {"open", "investigating"}
            ),
            unread_notifications=len(unread_notifs),
        ),
        classification_totals=cls_counts,
        severity_distribution=sev_counts,
        activity_trend=activity_trend,
        recent_incidents=[
            DashboardIncidentPreview(
                id=inc.id,
                title=inc.title,
                severity=inc.severity,  # type: ignore[arg-type]
                status=inc.status,  # type: ignore[arg-type]
                risk_score=inc.risk_score,
                created_at=ensure_utc(inc.created_at),
            )
            for inc in incident_rows[:5]
        ],
        recent_iocs=[
            ThreatIndicatorItem(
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
            for ind in ioc_rows[:5]
        ],
        ml_models=get_ml_models_telemetry(),
    )
