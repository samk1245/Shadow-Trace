"""ShadowTrace FastAPI application factory and lifespan manager."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.router import api_router
from app.core.config import Settings, get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging, get_logger
from app.core.rate_limit import register_rate_limiting
from app.core.security import RequestContextMiddleware, SecurityHeadersMiddleware
from app.core.telemetry import RuntimeTelemetryCollector, TelemetryMiddleware
from app.db.session import create_engine_for_settings, create_session_factory
from app.workers.correlation_worker import WorkspaceSweepManager

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialize database pools on startup and release resources on shutdown."""
    settings: Settings = app.state.settings
    engine = create_engine_for_settings(settings)
    session_factory = create_session_factory(engine)
    sweep_worker = WorkspaceSweepManager(
        enabled=settings.ENABLE_BACKGROUND_WORKERS,
        interval_seconds=settings.WORKER_SWEEP_INTERVAL_SECONDS,
    )
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.sweep_worker = sweep_worker
    sweep_worker.start(session_factory)

    logger.info(
        "shadowtrace_startup",
        app=settings.APP_NAME,
        version=settings.APP_VERSION,
        environment=settings.APP_ENV,
        db_driver=settings.database_driver,
        workers_enabled=settings.ENABLE_BACKGROUND_WORKERS,
    )
    try:
        yield
    finally:
        await sweep_worker.stop()
        await engine.dispose()
        logger.info("shadowtrace_shutdown")


def create_app(settings_override: Settings | None = None) -> FastAPI:
    """Create and configure a ShadowTrace FastAPI application instance."""
    settings = settings_override or get_settings()
    configure_logging(log_level=settings.LOG_LEVEL, log_format=settings.LOG_FORMAT)

    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description=(
            "Personal Digital Threat Intelligence & Security Analysis Platform API. "
            "Supports safe static, behavioral, and ML-assisted threat investigation."
        ),
        docs_url="/docs" if not settings.is_production else None,
        redoc_url="/redoc" if not settings.is_production else None,
        openapi_url="/openapi.json" if not settings.is_production else None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.telemetry = RuntimeTelemetryCollector()

    register_rate_limiting(app, settings)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID", "X-Workspace-ID"],
        expose_headers=["X-Request-ID"],
    )
    app.add_middleware(SecurityHeadersMiddleware, is_production=settings.is_production)
    app.add_middleware(TelemetryMiddleware)
    app.add_middleware(RequestContextMiddleware)

    register_exception_handlers(app)

    app.include_router(api_router, prefix=settings.API_PREFIX)

    @app.get("/", include_in_schema=False)
    async def root_status() -> dict[str, str]:
        return {
            "service": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "health": f"{settings.API_PREFIX}/health",
        }

    return app


app = create_app()
