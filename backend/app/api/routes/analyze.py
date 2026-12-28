"""Threat analysis REST API routes (URL, Static File, Email Phishing, and Login Logs)."""

import math
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, File, Query, Request, UploadFile
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_app_settings, get_current_auth, get_db, require_role
from app.core.config import Settings
from app.core.exceptions import BadRequestError, ResourceNotFoundError, ShadowTraceError
from app.models.analyses import EmailAnalysis, FileAnalysis, UrlAnalysis
from app.schemas.common import PaginationMeta
from app.schemas.file_email_analysis import (
    EmailAnalysisListItem,
    EmailAnalysisListResponse,
    EmailAnalysisResponse,
    EmailAnalyzeRequest,
    FileAnalysisListItem,
    FileAnalysisListResponse,
    FileAnalysisResponse,
)
from app.schemas.login_analysis import (
    LoginBatchListResponse,
    LoginEventListResponse,
    LoginLogAnalyzeResponse,
)
from app.schemas.url_analysis import (
    UrlAnalysisListItem,
    UrlAnalysisListResponse,
    UrlAnalysisResponse,
    UrlAnalyzeRequest,
    UrlBatchAnalyzeRequest,
    UrlBatchAnalyzeResponse,
    UrlBatchItemError,
)
from app.services.audit import record_audit_event
from app.services.auth_service import ensure_utc
from app.services.email_analyzer import analyze_and_persist_email, email_record_to_response
from app.services.file_analyzer import (
    analyze_and_persist_file,
    file_record_to_response,
    read_upload_bounded,
)
from app.services.login_analyzer import (
    analyze_and_persist_login_logs,
    get_login_batch_detail,
    list_login_batches,
    list_login_events,
)
from app.services.url_analyzer import analyze_and_persist_url, url_record_to_response
from app.services.url_features import normalize_and_parse_url

router = APIRouter(prefix="/analyze", tags=["Threat Analysis"])


@router.post(
    "/url",
    response_model=UrlAnalysisResponse,
    summary="Inspect a URL for phishing, SSRF, domain age, and threat intel signals",
)
async def analyze_url(
    payload: UrlAnalyzeRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("analyst")),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> UrlAnalysisResponse:
    """Analyze a URL safely and persist the result in the active workspace."""
    return await analyze_and_persist_url(
        db,
        payload=payload,
        workspace_id=auth.workspace.id,
        user_id=auth.user.id,
        settings=settings,
        request=request,
    )


@router.post(
    "/url/batch",
    response_model=UrlBatchAnalyzeResponse,
    summary="Batch inspect up to 20 URLs safely in the active workspace",
)
async def analyze_url_batch(
    payload: UrlBatchAnalyzeRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("analyst")),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> UrlBatchAnalyzeResponse:
    """Analyze a deduplicated batch of up to 20 URLs and aggregate verdicts."""
    seen: set[str] = set()
    targets: list[str] = []
    for raw in payload.urls:
        cleaned = raw.strip()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        targets.append(cleaned)

    if not targets:
        raise BadRequestError("Provide at least one non-empty URL to inspect.")

    workspace_id = auth.workspace.id
    user_id = auth.user.id
    results: list[UrlAnalysisResponse] = []
    errors: list[UrlBatchItemError] = []

    for target in targets:
        try:
            res = await analyze_and_persist_url(
                db,
                payload=UrlAnalyzeRequest(url=target, inspect_network=payload.inspect_network),
                workspace_id=workspace_id,
                user_id=user_id,
                settings=settings,
                request=request,
            )
            results.append(res)
        except (ShadowTraceError, ValueError) as exc:
            await db.rollback()
            errors.append(UrlBatchItemError(submitted_url=target, error=str(exc)))

    await record_audit_event(
        db,
        action="analysis.url_batch",
        resource_type="url_analysis",
        workspace_id=workspace_id,
        actor_user_id=user_id,
        status="success",
        request=request,
        details={
            "total_submitted": len(targets),
            "analyzed_count": len(results),
            "error_count": len(errors),
        },
    )
    await db.commit()

    return UrlBatchAnalyzeResponse(
        total_submitted=len(targets),
        analyzed_count=len(results),
        benign_count=sum(1 for r in results if r.classification == "benign"),
        suspicious_count=sum(1 for r in results if r.classification == "suspicious"),
        malicious_count=sum(1 for r in results if r.classification == "malicious"),
        results=results,
        errors=errors,
    )


@router.get(
    "/url/history",
    response_model=UrlAnalysisListResponse,
    summary="List recent URL analyses in the active workspace",
)
async def list_url_history(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=15, ge=1, le=100),
    classification: Literal["benign", "suspicious", "malicious"] | None = Query(default=None),
    q: str | None = Query(default=None, max_length=256),
    sort_by: Literal["created_at", "risk_score"] = Query(default="created_at"),
    sort_dir: Literal["asc", "desc"] = Query(default="desc"),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> UrlAnalysisListResponse:
    """Return paginated URL scan history scoped strictly to the active workspace."""
    filters = [UrlAnalysis.workspace_id == auth.workspace.id]
    if classification is not None:
        filters.append(UrlAnalysis.classification == classification)
    if q and q.strip():
        needle = f"%{q.strip()}%"
        filters.append(
            or_(
                UrlAnalysis.normalized_url.ilike(needle),
                UrlAnalysis.submitted_url.ilike(needle),
                UrlAnalysis.registered_domain.ilike(needle),
            )
        )

    total_items = int((await db.scalar(select(func.count(UrlAnalysis.id)).where(*filters))) or 0)
    total_pages = math.ceil(total_items / page_size) if total_items > 0 else 0
    offset = (page - 1) * page_size

    sort_col = UrlAnalysis.risk_score if sort_by == "risk_score" else UrlAnalysis.created_at
    order_clause = sort_col.asc() if sort_dir == "asc" else sort_col.desc()

    rows = (
        await db.scalars(
            select(UrlAnalysis)
            .where(*filters)
            .order_by(order_clause, UrlAnalysis.created_at.desc())
            .offset(offset)
            .limit(page_size)
        )
    ).all()

    return UrlAnalysisListResponse(
        items=[
            UrlAnalysisListItem(
                id=row.id,
                submitted_url=row.submitted_url,
                normalized_url=row.normalized_url,
                registered_domain=row.registered_domain,
                risk_score=row.risk_score,
                classification=row.classification,  # type: ignore[arg-type]
                intel_verdict=row.intel_verdict,
                has_https=row.has_https,
                is_shortener=row.is_shortener,
                domain_age_days=row.domain_age_days,
                created_at=ensure_utc(row.created_at),
            )
            for row in rows
        ],
        pagination=PaginationMeta(
            page=page,
            page_size=page_size,
            total_items=total_items,
            total_pages=total_pages,
        ),
    )


@router.get(
    "/url/{analysis_id}",
    response_model=UrlAnalysisResponse,
    summary="Retrieve a saved URL analysis detail record",
)
async def get_url_analysis_detail(
    analysis_id: uuid.UUID,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> UrlAnalysisResponse:
    """Fetch a persisted URL analysis scoped to the active workspace."""
    record = await db.scalar(
        select(UrlAnalysis).where(
            UrlAnalysis.id == analysis_id,
            UrlAnalysis.workspace_id == auth.workspace.id,
        )
    )
    if record is None:
        raise ResourceNotFoundError("URL analysis record not found.")

    parsed = normalize_and_parse_url(record.normalized_url)
    return url_record_to_response(
        record,
        features=parsed.features,
        rdap_status="ok" if record.domain_age_days is not None else "unavailable",
        network_status="ok" if record.redirect_chain else "skipped",
    )


@router.post(
    "/file",
    response_model=FileAnalysisResponse,
    summary="Inspect an uploaded file statically without execution",
)
async def analyze_file(
    request: Request,
    file: UploadFile = File(...),
    auth: AuthContext = Depends(require_role("analyst")),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> FileAnalysisResponse:
    """Safely inspect uploaded file magic bytes, hashes, entropy, and static structure."""
    filename, data = await read_upload_bounded(file, settings.MAX_UPLOAD_SIZE_BYTES)
    return await analyze_and_persist_file(
        db,
        filename=filename,
        data=data,
        workspace_id=auth.workspace.id,
        user_id=auth.user.id,
        settings=settings,
        request=request,
    )


@router.get(
    "/file/history",
    response_model=FileAnalysisListResponse,
    summary="List recent static file analyses in the active workspace",
)
async def list_file_history(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=15, ge=1, le=100),
    classification: Literal["benign", "suspicious", "malicious"] | None = Query(default=None),
    q: str | None = Query(default=None, max_length=256),
    sort_by: Literal["created_at", "risk_score", "file_size_bytes"] = Query(default="created_at"),
    sort_dir: Literal["asc", "desc"] = Query(default="desc"),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> FileAnalysisListResponse:
    """Return paginated file scan history scoped to the active workspace."""
    filters = [FileAnalysis.workspace_id == auth.workspace.id]
    if classification is not None:
        filters.append(FileAnalysis.classification == classification)
    if q and q.strip():
        needle = f"%{q.strip()}%"
        filters.append(
            or_(
                FileAnalysis.sanitized_filename.ilike(needle),
                FileAnalysis.sha256_hash.ilike(needle),
                FileAnalysis.magic_type.ilike(needle),
            )
        )

    total_items = int((await db.scalar(select(func.count(FileAnalysis.id)).where(*filters))) or 0)
    total_pages = math.ceil(total_items / page_size) if total_items > 0 else 0
    offset = (page - 1) * page_size

    sort_col_map = {
        "created_at": FileAnalysis.created_at,
        "risk_score": FileAnalysis.risk_score,
        "file_size_bytes": FileAnalysis.file_size_bytes,
    }
    sort_col = sort_col_map[sort_by]
    order_clause = sort_col.asc() if sort_dir == "asc" else sort_col.desc()

    rows = (
        await db.scalars(
            select(FileAnalysis)
            .where(*filters)
            .order_by(order_clause, FileAnalysis.created_at.desc())
            .offset(offset)
            .limit(page_size)
        )
    ).all()

    return FileAnalysisListResponse(
        items=[
            FileAnalysisListItem(
                id=row.id,
                sanitized_filename=row.sanitized_filename,
                declared_extension=row.declared_extension,
                magic_type=row.magic_type,
                file_size_bytes=row.file_size_bytes,
                sha256_hash=row.sha256_hash,
                risk_score=row.risk_score,
                classification=row.classification,  # type: ignore[arg-type]
                intel_verdict=row.intel_verdict,
                created_at=ensure_utc(row.created_at),
            )
            for row in rows
        ],
        pagination=PaginationMeta(
            page=page,
            page_size=page_size,
            total_items=total_items,
            total_pages=total_pages,
        ),
    )


@router.get(
    "/file/{analysis_id}",
    response_model=FileAnalysisResponse,
    summary="Retrieve a saved static file analysis detail record",
)
async def get_file_analysis_detail(
    analysis_id: uuid.UUID,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> FileAnalysisResponse:
    """Fetch a persisted file analysis scoped to the active workspace."""
    record = await db.scalar(
        select(FileAnalysis).where(
            FileAnalysis.id == analysis_id,
            FileAnalysis.workspace_id == auth.workspace.id,
        )
    )
    if record is None:
        raise ResourceNotFoundError("File analysis record not found.")
    return file_record_to_response(record)


@router.post(
    "/email",
    response_model=EmailAnalysisResponse,
    summary="Inspect pasted raw email headers and body for phishing and spoofing",
)
async def analyze_email(
    payload: EmailAnalyzeRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("analyst")),
    db: AsyncSession = Depends(get_db),
) -> EmailAnalysisResponse:
    """Analyze pasted email headers, SPF/DKIM/DMARC, links, and social engineering cues."""
    return await analyze_and_persist_email(
        db,
        payload=payload,
        workspace_id=auth.workspace.id,
        user_id=auth.user.id,
        request=request,
    )


@router.post(
    "/email/eml",
    response_model=EmailAnalysisResponse,
    summary="Upload and inspect a .eml RFC-5322 file without active rendering",
)
async def analyze_email_eml(
    request: Request,
    file: UploadFile = File(...),
    auth: AuthContext = Depends(require_role("analyst")),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> EmailAnalysisResponse:
    """Analyze an uploaded .eml file statically for spoofing and phishing lures."""
    filename, data = await read_upload_bounded(file, settings.MAX_UPLOAD_SIZE_BYTES)
    if not filename.lower().endswith((".eml", ".txt", ".msg")):
        raise BadRequestError("Only .eml or .txt email message files are accepted for EML inspection.")
    try:
        raw_email = data.decode("utf-8")
    except UnicodeDecodeError:
        raw_email = data.decode("latin-1", errors="replace")
    return await analyze_and_persist_email(
        db,
        payload=EmailAnalyzeRequest(raw_email=raw_email, source_type="eml"),
        workspace_id=auth.workspace.id,
        user_id=auth.user.id,
        request=request,
    )


@router.get(
    "/email/history",
    response_model=EmailAnalysisListResponse,
    summary="List recent email phishing analyses in the active workspace",
)
async def list_email_history(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=15, ge=1, le=100),
    classification: Literal["benign", "suspicious", "malicious"] | None = Query(default=None),
    q: str | None = Query(default=None, max_length=256),
    sort_by: Literal["created_at", "risk_score"] = Query(default="created_at"),
    sort_dir: Literal["asc", "desc"] = Query(default="desc"),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> EmailAnalysisListResponse:
    """Return paginated email phishing history scoped to the active workspace."""
    filters = [EmailAnalysis.workspace_id == auth.workspace.id]
    if classification is not None:
        filters.append(EmailAnalysis.classification == classification)
    if q and q.strip():
        needle = f"%{q.strip()}%"
        filters.append(
            or_(
                EmailAnalysis.subject.ilike(needle),
                EmailAnalysis.sender_email.ilike(needle),
                EmailAnalysis.sender_display_name.ilike(needle),
                EmailAnalysis.reply_to_email.ilike(needle),
            )
        )

    total_items = int((await db.scalar(select(func.count(EmailAnalysis.id)).where(*filters))) or 0)
    total_pages = math.ceil(total_items / page_size) if total_items > 0 else 0
    offset = (page - 1) * page_size

    sort_col = EmailAnalysis.risk_score if sort_by == "risk_score" else EmailAnalysis.created_at
    order_clause = sort_col.asc() if sort_dir == "asc" else sort_col.desc()

    rows = (
        await db.scalars(
            select(EmailAnalysis)
            .where(*filters)
            .order_by(order_clause, EmailAnalysis.created_at.desc())
            .offset(offset)
            .limit(page_size)
        )
    ).all()

    return EmailAnalysisListResponse(
        items=[
            EmailAnalysisListItem(
                id=row.id,
                source_type=row.source_type,
                sender_email=row.sender_email,
                subject=row.subject,
                spf_status=row.spf_status,
                dkim_status=row.dkim_status,
                dmarc_status=row.dmarc_status,
                risk_score=row.risk_score,
                classification=row.classification,  # type: ignore[arg-type]
                created_at=ensure_utc(row.created_at),
            )
            for row in rows
        ],
        pagination=PaginationMeta(
            page=page,
            page_size=page_size,
            total_items=total_items,
            total_pages=total_pages,
        ),
    )


@router.get(
    "/email/{analysis_id}",
    response_model=EmailAnalysisResponse,
    summary="Retrieve a saved email phishing analysis detail record",
)
async def get_email_analysis_detail(
    analysis_id: uuid.UUID,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> EmailAnalysisResponse:
    """Fetch a persisted email analysis scoped to the active workspace."""
    record = await db.scalar(
        select(EmailAnalysis).where(
            EmailAnalysis.id == analysis_id,
            EmailAnalysis.workspace_id == auth.workspace.id,
        )
    )
    if record is None:
        raise ResourceNotFoundError("Email analysis record not found.")
    return email_record_to_response(record)


@router.post(
    "/login-logs",
    response_model=LoginLogAnalyzeResponse,
    summary="Ingest an authentication CSV log batch and score anomalies via Isolation Forest",
)
async def analyze_login_logs(
    request: Request,
    file: UploadFile = File(...),
    auth: AuthContext = Depends(require_role("analyst")),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> LoginLogAnalyzeResponse:
    """Validate uploaded CSV login logs, engineer temporal/burst/geo features, and detect anomalies."""
    filename, data = await read_upload_bounded(file, settings.MAX_UPLOAD_SIZE_BYTES)
    return await analyze_and_persist_login_logs(
        db,
        filename=filename,
        raw_bytes=data,
        workspace_id=auth.workspace.id,
        user_id=auth.user.id,
        request=request,
    )


@router.get(
    "/login-logs/batches",
    response_model=LoginBatchListResponse,
    summary="List recent login CSV ingestion batches in the active workspace",
)
async def get_login_batches(
    limit: int = Query(default=20, ge=1, le=100),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> LoginBatchListResponse:
    """Return summarized login log ingestion batches for the active workspace."""
    return await list_login_batches(db, workspace_id=auth.workspace.id, limit=limit)


@router.get(
    "/login-logs/batches/{batch_id}",
    response_model=LoginLogAnalyzeResponse,
    summary="Retrieve scored events and summary for a login CSV import batch",
)
async def get_login_batch(
    batch_id: uuid.UUID,
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> LoginLogAnalyzeResponse:
    """Fetch persisted login anomaly results for a specific import batch."""
    return await get_login_batch_detail(db, workspace_id=auth.workspace.id, batch_id=batch_id)


@router.get(
    "/login-logs/events",
    response_model=LoginEventListResponse,
    summary="Paginate persisted login events in the active workspace",
)
async def get_login_events(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    batch_id: uuid.UUID | None = Query(default=None),
    anomalous_only: bool = Query(default=False),
    username: str | None = Query(default=None),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> LoginEventListResponse:
    """Query login events scoped to the active workspace."""
    return await list_login_events(
        db,
        workspace_id=auth.workspace.id,
        page=page,
        page_size=page_size,
        batch_id=batch_id,
        anomalous_only=anomalous_only,
        username=username,
    )
