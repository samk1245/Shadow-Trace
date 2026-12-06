"""Login anomaly detection service: CSV validation, Isolation Forest scoring, and persistence."""

import math
import uuid
from datetime import UTC, datetime

from fastapi import Request
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import BadRequestError, ResourceNotFoundError
from app.models.analyses import LoginEvent
from app.schemas.common import PaginationMeta
from app.schemas.login_analysis import (
    LoginBatchListResponse,
    LoginBatchSummary,
    LoginEventListResponse,
    LoginEventResult,
    LoginLogAnalyzeResponse,
)
from app.services.audit import record_audit_event
from app.services.auth_service import ensure_utc
from app.services.correlation import correlate_workspace_threats
from app.services.ioc_utils import upsert_threat_indicator
from app.services.login_features import engineer_login_features, parse_and_validate_login_csv
from app.services.ml_inference import score_login_batch


def login_event_to_result(row: LoginEvent) -> LoginEventResult:
    """Convert a persisted LoginEvent ORM record to API schema."""
    return LoginEventResult(
        id=row.id,
        import_batch_id=row.import_batch_id,
        event_timestamp=ensure_utc(row.event_timestamp),
        username=row.username,
        source_ip=row.source_ip,
        country_code=row.country_code,
        city=row.city,
        user_agent=row.user_agent,
        status=row.status,  # type: ignore[arg-type]
        failure_reason=row.failure_reason,
        anomaly_score=round(float(row.anomaly_score), 4),
        is_anomalous=bool(row.is_anomalous),
        model_version=row.model_version,
        anomaly_reasons=list(row.anomaly_reasons or []),
        created_at=ensure_utc(row.created_at),
    )


def _build_batch_narrative(
    *,
    total_events: int,
    anomalous_events: int,
    failed_events: int,
    unique_users: int,
    unique_ips: int,
    model_version: str,
    flagged_ips: list[str],
    flagged_users: list[str],
) -> tuple[str, str]:
    if anomalous_events == 0:
        explanation = (
            f"Evaluated {total_events} login events across {unique_users} user(s) and {unique_ips} source IP(s) "
            f"using {model_version}. No brute-force bursts, credential stuffing, or impossible-travel anomalies "
            f"were detected ({failed_events} routine failed attempt(s))."
        )
        recommended_action = (
            "No abnormal authentication sequences identified. Continue enforcing MFA and periodic log reviews."
        )
        return explanation, recommended_action

    ip_preview = ", ".join(flagged_ips[:4]) or "unknown"
    user_preview = ", ".join(flagged_users[:4]) or "multiple accounts"
    explanation = (
        f"Detected {anomalous_events} anomalous login event(s) out of {total_events} processed records "
        f"({failed_events} total failures) via {model_version}. Elevated risk centered on IP(s) [{ip_preview}] "
        f"targeting account(s) [{user_preview}]."
    )
    recommended_action = (
        "Enforce immediate password resets and revoke active sessions for affected accounts, verify MFA enrollment, "
        "and block or rate-limit flagged anomalous source IPs at your identity provider or edge firewall."
    )
    return explanation, recommended_action


async def analyze_and_persist_login_logs(
    db: AsyncSession,
    *,
    filename: str,
    raw_bytes: bytes,
    workspace_id: uuid.UUID,
    user_id: uuid.UUID,
    request: Request | None = None,
) -> LoginLogAnalyzeResponse:
    """Validate an uploaded login CSV, score with Isolation Forest + behavioral pipeline, and persist."""
    if not filename.lower().endswith((".csv", ".txt")):
        raise BadRequestError("Login log upload must be a .csv or .txt CSV file.")

    cleaned_df = parse_and_validate_login_csv(raw_bytes)
    engineered = engineer_login_features(cleaned_df)
    scores, flags, model_version = score_login_batch(engineered)

    import_batch_id = uuid.uuid4()
    now = datetime.now(UTC)
    work_df = engineered.dataframe

    records: list[LoginEvent] = []
    flagged_ip_scores: dict[str, tuple[float, int, set[str]]] = {}
    flagged_users_set: set[str] = set()

    for idx in range(len(work_df)):
        row = work_df.iloc[idx]
        score = float(scores[idx])
        is_anom = bool(flags[idx])
        reasons = list(engineered.behavioral_reasons[idx])
        if is_anom and not reasons:
            reasons.append(
                f"Statistical multi-feature outlier flagged by {model_version} (score {score:.2f})"
            )

        cc = str(row["country_code"]).strip() or None
        city = str(row["city"]).strip() or None
        ua = str(row["user_agent"]).strip() or None
        fail_reason = str(row["failure_reason"]).strip() or None
        username = str(row["username"])
        source_ip = str(row["source_ip"])
        ts = row["event_timestamp"]
        if isinstance(ts, datetime):
            event_ts = ensure_utc(ts)
        else:
            event_ts = ensure_utc(ts.to_pydatetime())

        record = LoginEvent(
            workspace_id=workspace_id,
            uploaded_by_user_id=user_id,
            import_batch_id=import_batch_id,
            event_timestamp=event_ts,
            username=username,
            source_ip=source_ip,
            country_code=cc,
            city=city,
            user_agent=ua,
            status=str(row["status"]),
            failure_reason=fail_reason,
            anomaly_score=score,
            is_anomalous=is_anom,
            model_version=model_version,
            anomaly_reasons=reasons,
            created_at=now,
        )
        records.append(record)

        if is_anom:
            flagged_users_set.add(username)
            prev_score, prev_cnt, prev_users = flagged_ip_scores.get(source_ip, (0.0, 0, set()))
            prev_users.add(username)
            flagged_ip_scores[source_ip] = (max(prev_score, score), prev_cnt + 1, prev_users)

    db.add_all(records)
    await db.flush()

    for ip, (max_ip_score, count, targeted_users) in flagged_ip_scores.items():
        severity = "critical" if max_ip_score >= 0.8 or count >= 6 else "high" if max_ip_score >= 0.6 or count >= 3 else "medium"
        await upsert_threat_indicator(
            db,
            workspace_id=workspace_id,
            user_id=user_id,
            ioc_type="ip",
            ioc_value=ip,
            category="anomalous_login_source",
            severity=severity,
            confidence=max_ip_score,
            source="ml_prediction",
            is_confirmed_malicious=False,
            tags=["login-monitoring", "isolation-forest"],
            notes=f"Flagged {count} anomalous auth event(s) targeting {', '.join(sorted(targeted_users)[:5])}.",
        )

    await correlate_workspace_threats(db, workspace_id=workspace_id, actor_user_id=user_id)

    total_events = len(records)
    anomalous_events = sum(1 for r in records if r.is_anomalous)
    failed_events = sum(1 for r in records if r.status == "failed")
    unique_users = int(work_df["username"].nunique())
    unique_ips = int(work_df["source_ip"].nunique())
    max_score = round(max((r.anomaly_score for r in records), default=0.0), 4)

    explanation, recommended_action = _build_batch_narrative(
        total_events=total_events,
        anomalous_events=anomalous_events,
        failed_events=failed_events,
        unique_users=unique_users,
        unique_ips=unique_ips,
        model_version=model_version,
        flagged_ips=sorted(flagged_ip_scores.keys()),
        flagged_users=sorted(flagged_users_set),
    )

    await record_audit_event(
        db,
        action="analysis.login_logs",
        resource_type="login_batch",
        resource_id=str(import_batch_id),
        workspace_id=workspace_id,
        actor_user_id=user_id,
        status="success",
        request=request,
        details={
            "filename": filename[:120],
            "total_events": total_events,
            "anomalous_events": anomalous_events,
            "model_version": model_version,
        },
    )
    await db.commit()

    ordered_records = sorted(
        records,
        key=lambda r: (not r.is_anomalous, -r.anomaly_score, r.event_timestamp),
    )[:500]

    return LoginLogAnalyzeResponse(
        batch=LoginBatchSummary(
            import_batch_id=import_batch_id,
            total_events=total_events,
            anomalous_events=anomalous_events,
            failed_events=failed_events,
            unique_users=unique_users,
            unique_ips=unique_ips,
            model_version=model_version,
            max_anomaly_score=max_score,
            created_at=now,
        ),
        events=[login_event_to_result(r) for r in ordered_records],
        explanation=explanation,
        recommended_action=recommended_action,
    )


async def list_login_batches(
    db: AsyncSession,
    *,
    workspace_id: uuid.UUID,
    limit: int = 20,
) -> LoginBatchListResponse:
    """Return recent CSV import batches summarized for the active workspace."""
    anomalous_expr = func.sum(case((LoginEvent.is_anomalous.is_(True), 1), else_=0))
    failed_expr = func.sum(case((LoginEvent.status == "failed", 1), else_=0))

    stmt = (
        select(
            LoginEvent.import_batch_id,
            func.count(LoginEvent.id).label("total_events"),
            anomalous_expr.label("anomalous_events"),
            failed_expr.label("failed_events"),
            func.count(func.distinct(LoginEvent.username)).label("unique_users"),
            func.count(func.distinct(LoginEvent.source_ip)).label("unique_ips"),
            func.max(LoginEvent.model_version).label("model_version"),
            func.max(LoginEvent.anomaly_score).label("max_anomaly_score"),
            func.max(LoginEvent.created_at).label("created_at"),
        )
        .where(LoginEvent.workspace_id == workspace_id)
        .group_by(LoginEvent.import_batch_id)
        .order_by(func.max(LoginEvent.created_at).desc())
        .limit(limit)
    )
    rows = (await db.execute(stmt)).all()
    batches = [
        LoginBatchSummary(
            import_batch_id=row.import_batch_id,
            total_events=int(row.total_events),
            anomalous_events=int(row.anomalous_events or 0),
            failed_events=int(row.failed_events or 0),
            unique_users=int(row.unique_users),
            unique_ips=int(row.unique_ips),
            model_version=str(row.model_version or "unknown"),
            max_anomaly_score=round(float(row.max_anomaly_score or 0.0), 4),
            created_at=ensure_utc(row.created_at),
        )
        for row in rows
    ]
    return LoginBatchListResponse(batches=batches)


async def get_login_batch_detail(
    db: AsyncSession,
    *,
    workspace_id: uuid.UUID,
    batch_id: uuid.UUID,
) -> LoginLogAnalyzeResponse:
    """Retrieve a single login ingestion batch and its scored events."""
    rows = (
        await db.scalars(
            select(LoginEvent)
            .where(
                LoginEvent.workspace_id == workspace_id,
                LoginEvent.import_batch_id == batch_id,
            )
            .order_by(LoginEvent.is_anomalous.desc(), LoginEvent.anomaly_score.desc(), LoginEvent.event_timestamp.asc())
        )
    ).all()
    if not rows:
        raise ResourceNotFoundError("Login log import batch not found.")

    total_events = len(rows)
    anomalous_rows = [r for r in rows if r.is_anomalous]
    failed_events = sum(1 for r in rows if r.status == "failed")
    unique_users = len({r.username for r in rows})
    unique_ips = len({r.source_ip for r in rows})
    max_score = round(max((r.anomaly_score for r in rows), default=0.0), 4)
    model_version = rows[0].model_version
    created_at = ensure_utc(rows[0].created_at)

    explanation, recommended_action = _build_batch_narrative(
        total_events=total_events,
        anomalous_events=len(anomalous_rows),
        failed_events=failed_events,
        unique_users=unique_users,
        unique_ips=unique_ips,
        model_version=model_version,
        flagged_ips=sorted({r.source_ip for r in anomalous_rows}),
        flagged_users=sorted({r.username for r in anomalous_rows}),
    )

    return LoginLogAnalyzeResponse(
        batch=LoginBatchSummary(
            import_batch_id=batch_id,
            total_events=total_events,
            anomalous_events=len(anomalous_rows),
            failed_events=failed_events,
            unique_users=unique_users,
            unique_ips=unique_ips,
            model_version=model_version,
            max_anomaly_score=max_score,
            created_at=created_at,
        ),
        events=[login_event_to_result(r) for r in rows[:500]],
        explanation=explanation,
        recommended_action=recommended_action,
    )


async def list_login_events(
    db: AsyncSession,
    *,
    workspace_id: uuid.UUID,
    page: int = 1,
    page_size: int = 25,
    batch_id: uuid.UUID | None = None,
    anomalous_only: bool = False,
    username: str | None = None,
) -> LoginEventListResponse:
    """Return paginated login events scoped to the active workspace."""
    filters = [LoginEvent.workspace_id == workspace_id]
    if batch_id is not None:
        filters.append(LoginEvent.import_batch_id == batch_id)
    if anomalous_only:
        filters.append(LoginEvent.is_anomalous.is_(True))
    if username and username.strip():
        filters.append(LoginEvent.username.ilike(f"%{username.strip()}%"))

    total_items = int((await db.scalar(select(func.count(LoginEvent.id)).where(*filters))) or 0)
    total_pages = math.ceil(total_items / page_size) if total_items > 0 else 0
    offset = (page - 1) * page_size

    rows = (
        await db.scalars(
            select(LoginEvent)
            .where(*filters)
            .order_by(LoginEvent.event_timestamp.desc())
            .offset(offset)
            .limit(page_size)
        )
    ).all()

    return LoginEventListResponse(
        items=[login_event_to_result(row) for row in rows],
        pagination=PaginationMeta(
            page=page,
            page_size=page_size,
            total_items=total_items,
            total_pages=total_pages,
        ),
    )
