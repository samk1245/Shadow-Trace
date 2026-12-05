"""Health, readiness, and platform architecture verification endpoints."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Request, Response, status

from app.api.deps import check_redis_health, get_app_settings
from app.core.config import Settings
from app.db.session import check_database_health
from app.schemas.common import (
    ArchitectureStatusResponse,
    DependencyStatus,
    HealthResponse,
    ModulePhaseStatus,
    ReadinessResponse,
)

router = APIRouter(tags=["System & Health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Liveness health check",
)
async def health_check(settings: Settings = Depends(get_app_settings)) -> HealthResponse:
    """Return service liveness metadata without requiring downstream dependencies."""
    return HealthResponse(
        status="ok",
        app=settings.APP_NAME,
        version=settings.APP_VERSION,
        environment=settings.APP_ENV,
        phase="Phase 3: URL Threat Analyzer",
        timestamp=datetime.now(UTC),
    )


@router.get(
    "/ready",
    response_model=ReadinessResponse,
    summary="Database and cache readiness probe",
)
async def readiness_check(
    request: Request,
    response: Response,
    settings: Settings = Depends(get_app_settings),
) -> ReadinessResponse:
    """Verify primary database connectivity and optional Redis availability."""
    db_ok, db_err = await check_database_health(request.app.state.engine)
    redis_status, redis_detail = await check_redis_health(settings)

    db_state = DependencyStatus(
        status="healthy" if db_ok else "unhealthy",
        driver=settings.database_driver,
        detail=db_err,
    )
    redis_state = DependencyStatus(
        status=redis_status,  # type: ignore[arg-type]
        driver="redis" if settings.REDIS_URL else None,
        detail=redis_detail,
    )

    overall_status = "ready" if db_ok else "degraded"
    if not db_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return ReadinessResponse(
        status=overall_status,
        database=db_state,
        redis=redis_state,
        timestamp=datetime.now(UTC),
    )


@router.get(
    "/system/architecture",
    response_model=ArchitectureStatusResponse,
    summary="Platform architecture and phase implementation status",
)
async def architecture_status(
    settings: Settings = Depends(get_app_settings),
) -> ArchitectureStatusResponse:
    """Return truthful implementation state for all ShadowTrace platform modules."""
    return ArchitectureStatusResponse(
        platform=settings.APP_NAME,
        version=settings.APP_VERSION,
        current_phase=3,
        phase_name="URL Threat Analyzer",
        security_controls=[
            "Strict Pydantic environment & secret validation",
            "Security headers (nosniff, X-Frame-Options DENY, Referrer-Policy, COOP)",
            "Request ID correlation & secret-redacted structured logging",
            "Sliding-window rate limiting middleware",
            "All 12 SQLAlchemy 2.x models & Alembic versioned schema",
            "Argon2id credential hashing & JWT refresh rotation with replay detection",
            "Workspace-isolated RBAC (owner, admin, analyst, viewer) & audit ledger",
            "SSRF-safe URL inspection blocking RFC-1918, loopback, and metadata IPs",
        ],
        modules=[
            ModulePhaseStatus(
                id="overview",
                name="Overview & Posture Console",
                route_prefix="/api/dashboard/overview",
                target_phase=7,
                status="scaffolded",
                summary="Phase 3 live backend health, auth context, and module telemetry active; posture metrics arrive in Phase 7.",
            ),
            ModulePhaseStatus(
                id="auth",
                name="Authentication & Workspace RBAC",
                route_prefix="/api/auth",
                target_phase=2,
                status="active",
                summary="Argon2id hashing, JWT access/refresh rotation, session revocation, and workspace RBAC active.",
            ),
            ModulePhaseStatus(
                id="url-analyzer",
                name="Intelligent URL Threat Analyzer",
                route_prefix="/api/analyze/url",
                target_phase=3,
                status="active",
                summary="Lexical parser, SSRF-safe redirect inspection, RDAP domain age, and external intel adapter active.",
            ),
            ModulePhaseStatus(
                id="file-analyzer",
                name="Suspicious File Analyzer",
                route_prefix="/api/analyze/file",
                target_phase=4,
                status="planned",
                summary="Zero-execution static metadata inspection, SHA-256 hashing, and hash intel lookup.",
            ),
            ModulePhaseStatus(
                id="email-intelligence",
                name="Email Phishing Intelligence",
                route_prefix="/api/analyze/email",
                target_phase=4,
                status="planned",
                summary="EML/raw parser, SPF/DKIM/DMARC evaluation, spoofing & social-engineering cues.",
            ),
            ModulePhaseStatus(
                id="login-monitoring",
                name="Login Anomaly Detection",
                route_prefix="/api/analyze/login-logs",
                target_phase=5,
                status="planned",
                summary="CSV auth log pipeline with Isolation Forest anomaly detection & explainability.",
            ),
            ModulePhaseStatus(
                id="threat-intelligence",
                name="Threat Intelligence & IOC Center",
                route_prefix="/api/threats",
                target_phase=7,
                status="planned",
                summary="Cross-module IOC correlation, filtering, pagination, and indicator export.",
            ),
            ModulePhaseStatus(
                id="ai-assistant",
                name="AI Security Assistant",
                route_prefix="/api/assistant/chat",
                target_phase=8,
                status="planned",
                summary="Grounded LLM security explainer with deterministic rule-based offline fallback.",
            ),
            ModulePhaseStatus(
                id="incident-reports",
                name="Incident Reports & PDF Export",
                route_prefix="/api/reports",
                target_phase=8,
                status="planned",
                summary="Automated incident tracking and ReportLab PDF investigation briefs.",
            ),
            ModulePhaseStatus(
                id="settings",
                name="Workspace & Security Settings",
                route_prefix="/api/settings",
                target_phase=2,
                status="active",
                summary="Session management, API integration status, RBAC roles, and audit log stream active.",
            ),
        ],
    )
