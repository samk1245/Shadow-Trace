"""Dashboard Overview & Analytics Export endpoints: posture, trends, engagement, and reports."""

from __future__ import annotations

import csv
import io
import uuid
from datetime import UTC, date, datetime, time, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_current_auth, get_db
from app.core.exceptions import BadRequestError
from app.core.security import sanitize_csv_cell
from app.models.analyses import EmailAnalysis, FileAnalysis, LoginEvent, UrlAnalysis
from app.models.auth import User, WorkspaceMember
from app.models.governance import Notification
from app.models.intelligence import SecurityIncident, ThreatIndicator
from app.schemas.threat_intel import (
    ActivityTrendPoint,
    ClassificationBreakdown,
    DashboardIncidentPreview,
    DashboardModuleCounts,
    DashboardOverviewResponse,
    EngagementMetrics,
    EventDistributionItem,
    OperatorActivityItem,
    SeverityBreakdown,
    ThreatIndicatorItem,
)
from app.services.audit import record_audit_event
from app.services.auth_service import ensure_utc
from app.services.correlation import recompute_workspace_posture_score
from app.services.ml_inference import get_ml_models_telemetry
from app.services.pdf_reporter import generate_analytics_pdf_bytes

router = APIRouter(prefix="/dashboard", tags=["Dashboard Overview & Analytics"])


def _resolve_date_window(
    days: int,
    date_from: date | None,
    date_to: date | None,
) -> tuple[date, date, list[date], datetime, datetime]:
    today = datetime.now(UTC).date()
    if date_from is not None or date_to is not None:
        end_d = date_to or today
        start_d = date_from or (end_d - timedelta(days=days - 1))
        if start_d > end_d:
            raise BadRequestError("date_from must be on or before date_to.")
        span_days = (end_d - start_d).days + 1
        if span_days > 180:
            raise BadRequestError("Analytics date range cannot exceed 180 days.")
        day_list = [start_d + timedelta(days=offset) for offset in range(span_days)]
    else:
        end_d = today
        start_d = today - timedelta(days=days - 1)
        day_list = [start_d + timedelta(days=offset) for offset in range(days)]

    window_start = datetime.combine(start_d, time.min, tzinfo=UTC)
    window_end = datetime.combine(end_d, time.max, tzinfo=UTC)
    return start_d, end_d, day_list, window_start, window_end


async def _compute_dashboard_overview(
    db: AsyncSession,
    *,
    auth: AuthContext,
    days: int,
    date_from: date | None,
    date_to: date | None,
) -> DashboardOverviewResponse:
    ws_id = auth.workspace.id
    start_d, end_d, day_list, window_start, window_end = _resolve_date_window(
        days, date_from, date_to
    )
    span_days = len(day_list)
    prev_start = window_start - timedelta(days=span_days)
    prev_end = window_start - timedelta(microseconds=1)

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
                    func.coalesce(func.sum(model.risk_score), 0),
                ).where(model.workspace_id == ws_id)
            )
        ).one()
        return (
            int(row[0] or 0),
            int(row[1] or 0),
            int(row[2] or 0),
            int(row[3] or 0),
            float(row[4] or 0.0),
        )

    url_total, url_benign, url_suspicious, url_malicious, url_risk_sum = await _scan_stats(
        UrlAnalysis
    )
    file_total, file_benign, file_suspicious, file_malicious, file_risk_sum = await _scan_stats(
        FileAnalysis
    )
    email_total, email_benign, email_suspicious, email_malicious, email_risk_sum = (
        await _scan_stats(EmailAnalysis)
    )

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
                    func.sum(case((ThreatIndicator.is_confirmed_malicious.is_(True), 1), else_=0)),
                    0,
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

    inc_stats_row = (
        await db.execute(
            select(
                func.count(SecurityIncident.id),
                func.coalesce(
                    func.sum(
                        case((SecurityIncident.status.in_(["open", "investigating"]), 1), else_=0)
                    ),
                    0,
                ),
                func.coalesce(
                    func.sum(
                        case((SecurityIncident.status.in_(["mitigated", "closed"]), 1), else_=0)
                    ),
                    0,
                ),
            ).where(SecurityIncident.workspace_id == ws_id)
        )
    ).one()
    total_incidents = int(inc_stats_row[0] or 0)
    open_incidents = int(inc_stats_row[1] or 0)
    resolved_incidents = int(inc_stats_row[2] or 0)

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

    total_members = int(
        (
            await db.scalar(
                select(func.count(WorkspaceMember.id)).where(
                    WorkspaceMember.workspace_id == ws_id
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

    trend_map: dict[str, dict[str, int]] = {
        d.isoformat(): {"url": 0, "file": 0, "email": 0, "login_anomalies": 0}
        for d in day_list
    }

    url_window_rows = (
        await db.execute(
            select(UrlAnalysis.created_at, UrlAnalysis.user_id).where(
                UrlAnalysis.workspace_id == ws_id,
                UrlAnalysis.created_at >= window_start,
                UrlAnalysis.created_at <= window_end,
            )
        )
    ).all()
    file_window_rows = (
        await db.execute(
            select(FileAnalysis.created_at, FileAnalysis.user_id).where(
                FileAnalysis.workspace_id == ws_id,
                FileAnalysis.created_at >= window_start,
                FileAnalysis.created_at <= window_end,
            )
        )
    ).all()
    email_window_rows = (
        await db.execute(
            select(EmailAnalysis.created_at, EmailAnalysis.user_id).where(
                EmailAnalysis.workspace_id == ws_id,
                EmailAnalysis.created_at >= window_start,
                EmailAnalysis.created_at <= window_end,
            )
        )
    ).all()
    login_anomaly_rows = (
        await db.execute(
            select(LoginEvent.created_at, LoginEvent.uploaded_by_user_id).where(
                LoginEvent.workspace_id == ws_id,
                LoginEvent.is_anomalous.is_(True),
                LoginEvent.created_at >= window_start,
                LoginEvent.created_at <= window_end,
            )
        )
    ).all()

    operator_counts: dict[uuid.UUID, int] = {}

    for dt, uid in url_window_rows:
        key = ensure_utc(dt).date().isoformat()
        if key in trend_map:
            trend_map[key]["url"] += 1
        if uid is not None:
            operator_counts[uid] = operator_counts.get(uid, 0) + 1
    for dt, uid in file_window_rows:
        key = ensure_utc(dt).date().isoformat()
        if key in trend_map:
            trend_map[key]["file"] += 1
        if uid is not None:
            operator_counts[uid] = operator_counts.get(uid, 0) + 1
    for dt, uid in email_window_rows:
        key = ensure_utc(dt).date().isoformat()
        if key in trend_map:
            trend_map[key]["email"] += 1
        if uid is not None:
            operator_counts[uid] = operator_counts.get(uid, 0) + 1
    for dt, uid in login_anomaly_rows:
        key = ensure_utc(dt).date().isoformat()
        if key in trend_map:
            trend_map[key]["login_anomalies"] += 1
        if uid is not None:
            operator_counts[uid] = operator_counts.get(uid, 0) + 1

    # Previous window volume for real activity delta calculation
    prev_url = int(
        (
            await db.scalar(
                select(func.count(UrlAnalysis.id)).where(
                    UrlAnalysis.workspace_id == ws_id,
                    UrlAnalysis.created_at >= prev_start,
                    UrlAnalysis.created_at <= prev_end,
                )
            )
        )
        or 0
    )
    prev_file = int(
        (
            await db.scalar(
                select(func.count(FileAnalysis.id)).where(
                    FileAnalysis.workspace_id == ws_id,
                    FileAnalysis.created_at >= prev_start,
                    FileAnalysis.created_at <= prev_end,
                )
            )
        )
        or 0
    )
    prev_email = int(
        (
            await db.scalar(
                select(func.count(EmailAnalysis.id)).where(
                    EmailAnalysis.workspace_id == ws_id,
                    EmailAnalysis.created_at >= prev_start,
                    EmailAnalysis.created_at <= prev_end,
                )
            )
        )
        or 0
    )
    prev_window_scans = prev_url + prev_file + prev_email
    current_window_scans = len(url_window_rows) + len(file_window_rows) + len(email_window_rows)

    if prev_window_scans > 0:
        activity_delta_pct = round(
            ((current_window_scans - prev_window_scans) / prev_window_scans) * 100.0, 1
        )
    elif current_window_scans > 0:
        activity_delta_pct = 100.0
    else:
        activity_delta_pct = 0.0

    # Windowed IOC & incident counts for event distribution
    iocs_in_window = int(
        (
            await db.scalar(
                select(func.count(ThreatIndicator.id)).where(
                    ThreatIndicator.workspace_id == ws_id,
                    ThreatIndicator.last_seen_at >= window_start,
                    ThreatIndicator.last_seen_at <= window_end,
                )
            )
        )
        or 0
    )
    incidents_in_window = int(
        (
            await db.scalar(
                select(func.count(SecurityIncident.id)).where(
                    SecurityIncident.workspace_id == ws_id,
                    SecurityIncident.created_at >= window_start,
                    SecurityIncident.created_at <= window_end,
                )
            )
        )
        or 0
    )

    event_distribution = [
        EventDistributionItem(category="url", label="URL Scans", count=len(url_window_rows)),
        EventDistributionItem(category="file", label="File Scans", count=len(file_window_rows)),
        EventDistributionItem(category="email", label="Email Scans", count=len(email_window_rows)),
        EventDistributionItem(
            category="login_anomalies",
            label="Login Anomalies",
            count=len(login_anomaly_rows),
        ),
        EventDistributionItem(category="ioc", label="Active IOCs", count=iocs_in_window),
        EventDistributionItem(
            category="incident", label="Incidents", count=incidents_in_window
        ),
    ]

    scans_per_operator: list[OperatorActivityItem] = []
    if operator_counts:
        users = (
            await db.scalars(select(User).where(User.id.in_(list(operator_counts.keys()))))
        ).all()
        user_map = {u.id: u for u in users}
        for uid, cnt in sorted(operator_counts.items(), key=lambda pair: pair[1], reverse=True)[
            :10
        ]:
            u = user_map.get(uid)
            if u is not None:
                scans_per_operator.append(
                    OperatorActivityItem(
                        user_id=u.id,
                        full_name=u.full_name,
                        email=u.email,
                        scan_count=cnt,
                    )
                )

    total_scans_all = url_total + file_total + email_total
    avg_risk = (
        round((url_risk_sum + file_risk_sum + email_risk_sum) / total_scans_all, 1)
        if total_scans_all > 0
        else 0.0
    )
    flagged_rate = (
        round(((cls_counts.suspicious + cls_counts.malicious) / total_scans_all) * 100.0, 1)
        if total_scans_all > 0
        else 0.0
    )
    resolution_rate = (
        round((resolved_incidents / total_incidents) * 100.0, 1)
        if total_incidents > 0
        else 100.0
    )

    engagement = EngagementMetrics(
        total_scans_in_window=current_window_scans,
        previous_window_scans=prev_window_scans,
        activity_delta_pct=activity_delta_pct,
        active_operators_in_window=len(operator_counts),
        total_workspace_members=total_members,
        avg_risk_score=avg_risk,
        flagged_verdict_rate_pct=flagged_rate,
        resolution_rate_pct=resolution_rate,
        scans_per_operator=scans_per_operator,
    )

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
        window_start=start_d.isoformat(),
        window_end=end_d.isoformat(),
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
        event_distribution=event_distribution,
        engagement_metrics=engagement,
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


@router.get(
    "/overview",
    response_model=DashboardOverviewResponse,
    summary="Retrieve live workspace security posture score, KPI totals, engagement, and trends",
)
async def get_dashboard_overview(
    days: int = Query(default=14, ge=1, le=90),
    date_from: date | None = Query(default=None),
    date_to: date | None = Query(default=None),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> DashboardOverviewResponse:
    """Aggregate live telemetry from database tables strictly scoped to the active workspace."""
    return await _compute_dashboard_overview(
        db, auth=auth, days=days, date_from=date_from, date_to=date_to
    )


@router.get(
    "/export",
    summary="Export workspace analytics & engagement report as CSV or sanitized PDF",
)
async def export_dashboard_analytics(
    request: Request,
    format: Literal["csv", "pdf"] = Query(default="csv"),
    days: int = Query(default=14, ge=1, le=90),
    date_from: date | None = Query(default=None),
    date_to: date | None = Query(default=None),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """Export real analytics trends, event distribution, and operator engagement as CSV or PDF."""
    data = await _compute_dashboard_overview(
        db, auth=auth, days=days, date_from=date_from, date_to=date_to
    )
    window_label = f"{data.window_start} to {data.window_end}"

    await record_audit_event(
        db,
        action="dashboard.analytics_exported",
        resource_type="dashboard_analytics",
        resource_id=str(auth.workspace.id),
        workspace_id=auth.workspace.id,
        actor_user_id=auth.user.id,
        status="success",
        request=request,
        details={"format": format, "window": window_label},
    )
    await db.commit()

    if format == "pdf":
        pdf_bytes = generate_analytics_pdf_bytes(
            workspace=auth.workspace,
            window_label=window_label,
            posture_score=data.posture_score,
            posture_grade=data.posture_grade,
            module_counts=data.module_counts.model_dump(),
            engagement=data.engagement_metrics.model_dump(mode="json"),
            event_distribution=[d.model_dump() for d in data.event_distribution],
            activity_trend=[p.model_dump() for p in data.activity_trend],
            generated_by_email=auth.user.email,
        )
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": 'attachment; filename="shadowtrace-analytics-report.pdf"'
            },
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Section", "Key / Date", "Value 1", "Value 2", "Value 3", "Value 4"])
    writer.writerow(
        [
            "Summary",
            sanitize_csv_cell(window_label),
            f"posture={data.posture_score}",
            f"grade={data.posture_grade}",
            f"scans_in_window={data.engagement_metrics.total_scans_in_window}",
            f"delta_pct={data.engagement_metrics.activity_delta_pct}",
        ]
    )
    for item in data.event_distribution:
        writer.writerow(
            [
                "EventDistribution",
                sanitize_csv_cell(item.label),
                item.count,
                "",
                "",
                "",
            ]
        )
    for op in data.engagement_metrics.scans_per_operator:
        writer.writerow(
            [
                "OperatorEngagement",
                sanitize_csv_cell(op.email),
                sanitize_csv_cell(op.full_name),
                op.scan_count,
                "",
                "",
            ]
        )
    for pt in data.activity_trend:
        writer.writerow(
            [
                "DailyTrend",
                sanitize_csv_cell(pt.date),
                pt.url,
                pt.file,
                pt.email,
                pt.login_anomalies,
            ]
        )

    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="shadowtrace-analytics-report.csv"'
        },
    )
