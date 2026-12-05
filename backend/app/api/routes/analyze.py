"""Threat analysis REST API routes (Phase 3: URL Threat Analyzer)."""

import math
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_app_settings, get_current_auth, get_db, require_role
from app.core.config import Settings
from app.core.exceptions import ResourceNotFoundError
from app.models.analyses import UrlAnalysis
from app.schemas.common import PaginationMeta
from app.schemas.url_analysis import (
    UrlAnalysisListItem,
    UrlAnalysisListResponse,
    UrlAnalysisResponse,
    UrlAnalyzeRequest,
)
from app.services.auth_service import ensure_utc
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


@router.get(
    "/url/history",
    response_model=UrlAnalysisListResponse,
    summary="List recent URL analyses in the active workspace",
)
async def list_url_history(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=15, ge=1, le=100),
    classification: Literal["benign", "suspicious", "malicious"] | None = Query(default=None),
    auth: AuthContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
) -> UrlAnalysisListResponse:
    """Return paginated URL scan history scoped strictly to the active workspace."""
    filters = [UrlAnalysis.workspace_id == auth.workspace.id]
    if classification is not None:
        filters.append(UrlAnalysis.classification == classification)

    total_items = int((await db.scalar(select(func.count(UrlAnalysis.id)).where(*filters))) or 0)
    total_pages = math.ceil(total_items / page_size) if total_items > 0 else 0
    offset = (page - 1) * page_size

    rows = (
        await db.scalars(
            select(UrlAnalysis)
            .where(*filters)
            .order_by(UrlAnalysis.created_at.desc())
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
