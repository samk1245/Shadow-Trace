"""Dashboard Overview endpoint computing live telemetry, posture score, trends, and ML status."""

from datetime import UTC, datetime, time, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import case, func, select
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

    async def _scan_stats(model: type[UrlAnalysis] | type[FileAnalysis] | type[EmailAnalysis]):
        row = (
            await db.execute(
                select(
                    func.count(model.id),
                    func.coalesce(func.sum(case((model.classification == "benign", 1), else_=0)), 0),
                    func.coalesce(
                        func.sum(case((model.classification == "suspicious", 1), else_=0)), 0
                    ),
                    func.coalesce(
                        func.sum(case((model.classification == "malicious", 1), else_=0)), 0
                    ),
                ).where(model.workspace_id == ws_id)
            )
        ).one()
        return int(row[0] or 0), int(row[1] or 0), int(row[2] or 0), int(row[3] or 0)

    url_total, url_benign, url_suspicious, url_malicious = await _scan_stats(UrlAnalysis)
    file_total, file_benign, file_suspicious, file_malicious = await _scan_stats(FileAnalysis)
    email_total, email_benign, email_suspicious, email_malicious = await _scan_stats(EmailAnalysis)

    login_row = (
        await db.execute(
            select(
                func.count(LoginEvent.id),
                func.coalesce(func.sum(case((LoginEvent.is_anomalous.is_(True), 1), else_=0)), 0),
            ).where(LoginEvent.workspace_id == ws_id)
        )
    ).one()
    login_total = int(login_row[0] or 0)
    anomalous_logins = int(login_row[1] or 0)

    ioc_row = (
        await db.execute(
            select(
                func.count(ThreatIndicator.id),
                func.coalesce(
                    func.sum(case((ThreatIndicator.is_confirmed_malicious.is_(True), 1), else_=0)), 0
                ),
                func.coalesce(
                    func.sum(case((ThreatIndicator.severity == "low", 1), else_=0)), 0
                ),
                func.coalesce(
                    func.sum(case((ThreatIndicator.severity == "medium", 1), else_=0)), 0
                ),
                func.coalesce(
                    func.sum(case((ThreatIndicator.severity == "high", 1), else_=0)), 0
                ),
                func.coalesce(
                    func.sum(case((ThreatIndicator.severity == "critical", 1), else_=0)), 0
                ),
            ).where(ThreatIndicator.workspace_id == ws_id)
        )
    ).one()
    total_iocs = int(ioc_row[0] or 0)
    confirmed_malicious_iocs = int(ioc_row[1] or 0)

    open_incidents = int(
        (
            await db.scalar(
                select(func.count(SecurityIncident.id)).where(
                    SecurityIncident.workspace_id == ws_id,
                    SecurityIncident.status.in_(["open", "investigating"]),
                )
            )
        )
        or 0
    )
    unread_notifs_count = int(
        (
            await db.scalar(
                select(func.count(Notification.id)).where(
                    Notification.workspace_id == ws_id,
                    Notification.user_id == auth.user.id,
                    Notification.is_read.is_(False),
                )
            )
        )
        or 0
    )

    cls_counts = ClassificationBreakdown(
        benign=url_benign + file_benign + email_benign,
        suspicious=url_suspicious + file_suspicious + email_suspicious,
        malicious=url_malicious + file_malicious + email_malicious,
    )

    sev_counts = SeverityBreakdown(
        low=int(ioc_row[2] or 0),
        medium=int(ioc_row[3] or 0),
        high=int(ioc_row[4] or 0),
        critical=int(ioc_row[5] or 0),
    )

    today = datetime.now(UTC).date()
    day_list = [(today - timedelta(days=offset)) for offset in range(days - 1, -1, -1)]
    window_start = datetime.combine(day_list[0], time.min, tzinfo=UTC)
    trend_map: dict[str, dict[str, int]] = {
        d.isoformat(): {"url": 0, "file": 0, "email": 0, "login_anomalies": 0}
        for d in day_list
    }

    url_dates = (
        await db.scalars(
            select(UrlAnalysis.created_at).where(
                UrlAnalysis.workspace_id == ws_id,
                UrlAnalysis.created_at >= window_start,
            )
        )
    ).all()
    file_dates = (
        await db.scalars(
            select(FileAnalysis.created_at).where(
                FileAnalysis.workspace_id == ws_id,
                FileAnalysis.created_at >= window_start,
            )
        )
    ).all()
    email_dates = (
        await db.scalars(
            select(EmailAnalysis.created_at).where(
                EmailAnalysis.workspace_id == ws_id,
                EmailAnalysis.created_at >= window_start,
            )
        )
    ).all()
    login_anomaly_dates = (
        await db.scalars(
            select(LoginEvent.created_at).where(
                LoginEvent.workspace_id == ws_id,
                LoginEvent.is_anomalous.is_(True),
                LoginEvent.created_at >= window_start,
            )
        )
    ).all()

    for dt in url_dates:
        key = ensure_utc(dt).date().isoformat()
        if key in trend_map:
            trend_map[key]["url"] += 1
    for dt in file_dates:
        key = ensure_utc(dt).date().isoformat()
        if key in trend_map:
            trend_map[key]["file"] += 1
    for dt in email_dates:
        key = ensure_utc(dt).date().isoformat()
        if key in trend_map:
            trend_map[key]["email"] += 1
    for dt in login_anomaly_dates:
        key = ensure_utc(dt).date().isoformat()
        if key in trend_map:
            trend_map[key]["login_anomalies"] += 1

    activity_trend = [
        ActivityTrendPoint(date=d.isoformat(), **trend_map[d.isoformat()]) for d in day_list
    ]

    recent_incidents_rows = (
        await db.scalars(
            select(SecurityIncident)
            .where(SecurityIncident.workspace_id == ws_id)
            .order_by(SecurityIncident.created_at.desc())
            .limit(5)
        )
    ).all()
    recent_iocs_rows = (
        await db.scalars(
            select(ThreatIndicator)
            .where(ThreatIndicator.workspace_id == ws_id)
            .order_by(ThreatIndicator.last_seen_at.desc())
            .limit(5)
        )
    ).all()

    return DashboardOverviewResponse(
        workspace_id=ws_id,
        posture_score=posture_score,
        posture_grade=posture_grade,  # type: ignore[arg-type]
        posture_factors=posture_factors,
        module_counts=DashboardModuleCounts(
            url_scans=url_total,
            file_scans=file_total,
            email_scans=email_total,
            login_events=login_total,
            anomalous_logins=anomalous_logins,
            total_iocs=total_iocs,
            confirmed_malicious_iocs=confirmed_malicious_iocs,
            open_incidents=open_incidents,
            unread_notifications=unread_notifs_count,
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
            for inc in recent_incidents_rows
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
            for ind in recent_iocs_rows
        ],
        ml_models=get_ml_models_telemetry(),
    )
