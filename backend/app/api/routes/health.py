"""Health, readiness, and platform architecture verification endpoints."""

from datetime import UTC, datetime
import time
from typing import Any

from fastapi import APIRouter, Depends, Request, Response, status

from app.api.deps import AuthContext, check_redis_health, get_app_settings, get_current_auth
from app.core.config import Settings
from app.core.telemetry import RuntimeTelemetryCollector
from app.db.session import check_database_health
from app.services.ml_inference import get_ml_models_telemetry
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
        phase="Phase 10: Complete Threat Intelligence Platform",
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
        current_phase=10,
        phase_name="Full Platform Operational",
        security_controls=[
            "Strict Pydantic environment & secret validation",
            "Security headers (nosniff, X-Frame-Options DENY, Referrer-Policy, COOP)",
            "Request ID correlation & secret-redacted structured logging",
            "Sliding-window rate limiting middleware",
            "All 12 SQLAlchemy 2.x models & Alembic versioned schema",
            "Argon2id credential hashing & JWT refresh rotation with replay detection",
            "Workspace-isolated RBAC (owner, admin, analyst, viewer) & audit ledger",
            "SSRF-safe URL inspection blocking RFC-1918, loopback, and metadata IPs",
            "Zero-execution static file inspection & RFC-5322/EML phishing analyzer",
            "XGBoost URL classifier & Isolation Forest login anomaly scoring",
            "Cross-module Threat Correlation Engine, Security Posture Score & ReportLab PDF export",
        ],
        modules=[
            ModulePhaseStatus(
                id="overview",
                name="Overview & Posture Console",
                route_prefix="/api/dashboard/overview",
                target_phase=7,
                status="active",
                summary="Live workspace Security Posture Score, PostgreSQL telemetry KPIs, Recharts trends, and ML status active.",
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
                summary="Lexical parser, SSRF-safe redirect inspection, RDAP domain age, external intel, and XGBoost ML active.",
            ),
            ModulePhaseStatus(
                id="file-analyzer",
                name="Suspicious File Analyzer",
                route_prefix="/api/analyze/file",
                target_phase=4,
                status="active",
                summary="Zero-execution magic-byte validation, SHA-256 hashing, archive/macro inspection, and hash intel active.",
            ),
            ModulePhaseStatus(
                id="email-intelligence",
                name="Email Phishing Intelligence",
                route_prefix="/api/analyze/email",
                target_phase=4,
                status="active",
                summary="EML/raw parser, SPF/DKIM/DMARC evaluation, spoofing & social-engineering cues active.",
            ),
            ModulePhaseStatus(
                id="login-monitoring",
                name="Login Anomaly Detection",
                route_prefix="/api/analyze/login-logs",
                target_phase=5,
                status="active",
                summary="Pandas CSV validation & Isolation Forest behavioral anomaly detection active.",
            ),
            ModulePhaseStatus(
                id="threat-intelligence",
                name="Threat Intelligence & IOC Center",
                route_prefix="/api/threats",
                target_phase=7,
                status="active",
                summary="Cross-module IOC correlation, filtering, pagination, export, and 3D threat topology active.",
            ),
            ModulePhaseStatus(
                id="ai-assistant",
                name="AI Security Assistant",
                route_prefix="/api/assistant/chat",
                target_phase=8,
                status="active",
                summary="Grounded LLM security explainer with deterministic rule-based offline fallback active.",
            ),
            ModulePhaseStatus(
                id="incident-reports",
                name="Incident Reports & PDF Export",
                route_prefix="/api/reports",
                target_phase=8,
                status="active",
                summary="Automated incident tracking and sanitized ReportLab PDF investigation briefs active.",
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


@router.get(
    "/system/ml-models",
    summary="Inspect loaded ML classifiers, versions, and evaluation metrics",
)
async def ml_models_status() -> dict[str, Any]:
    """Return active model availability, feature counts, and benchmark evaluation metrics."""
    return get_ml_models_telemetry()


@router.get(
    "/system/workers",
    summary="Inspect background correlation worker lifecycle and sweep metrics",
)
async def worker_status(request: Request) -> dict[str, Any]:
    """Return operational status of the background workspace threat correlation worker."""
    worker = getattr(request.app.state, "sweep_worker", None)
    if worker is None:
        return {
            "enabled": False,
            "running": False,
            "interval_seconds": 300,
            "sweeps_completed": 0,
            "last_sweep_at": None,
            "last_workspaces_scanned": 0,
            "last_incidents_created": 0,
            "last_incidents_updated": 0,
            "last_error": None,
        }
    return worker.stats.to_dict()


@router.get(
    "/system/health-metrics",
    summary="Inspect live system health, database latency, error rates, and sanitized API errors",
)
async def system_health_metrics(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, Any]:
    """Return runtime observability metrics; detailed API error ring-buffer is admin/owner only."""
    db_start = time.perf_counter()
    db_ok, db_err = await check_database_health(request.app.state.engine)
    db_latency_ms = round((time.perf_counter() - db_start) * 1000.0, 2)

    redis_status, redis_detail = await check_redis_health(settings)
    collector: RuntimeTelemetryCollector | None = getattr(request.app.state, "telemetry", None)
    include_errors = auth.role in {"owner", "admin"}
    telemetry_snapshot = (
        collector.snapshot(include_recent_errors=include_errors)
        if collector is not None
        else {
            "started_at": datetime.now(UTC).isoformat(),
            "uptime_seconds": 0,
            "total_requests": 0,
            "status_breakdown": {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0},
            "error_rate_pct": 0.0,
            "server_error_rate_pct": 0.0,
            "latency_ms": {"avg": 0.0, "p50": 0.0, "p95": 0.0, "sample_count": 0},
            "recent_errors_accessible": include_errors,
            "recent_errors": [],
        }
    )

    worker = getattr(request.app.state, "sweep_worker", None)
    worker_info = (
        worker.stats.to_dict()
        if worker is not None
        else {"enabled": False, "running": False, "sweeps_completed": 0, "last_error": None}
    )

    return {
        "status": "healthy" if db_ok and telemetry_snapshot["server_error_rate_pct"] < 5.0 else "degraded",
        "environment": settings.APP_ENV,
        "version": settings.APP_VERSION,
        "database": {
            "status": "healthy" if db_ok else "unhealthy",
            "driver": settings.database_driver,
            "latency_ms": db_latency_ms,
            "detail": db_err,
        },
        "redis": {
            "status": redis_status,
            "detail": redis_detail,
        },
        "ml_models": get_ml_models_telemetry(),
        "worker": worker_info,
        "telemetry": telemetry_snapshot,
        "timestamp": datetime.now(UTC).isoformat(),
    }
