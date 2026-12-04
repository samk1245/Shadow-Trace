"""API rate-limiting configuration backed by Redis or in-memory storage."""

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address

from app.core.config import Settings


def build_limiter(settings: Settings) -> Limiter:
    """Create a sliding-window limiter using Redis when configured, else memory."""
    storage_uri = settings.REDIS_URL or "memory://"
    return Limiter(
        key_func=get_remote_address,
        default_limits=[settings.RATE_LIMIT_DEFAULT],
        storage_uri=storage_uri,
        in_memory_fallback_enabled=True,
    )


def register_rate_limiting(app: FastAPI, settings: Settings) -> Limiter:
    """Register SlowAPI middleware and structured 429 JSON responses."""
    limiter = build_limiter(settings)
    app.state.limiter = limiter

    @app.exception_handler(RateLimitExceeded)
    async def handle_rate_limit(request: Request, exc: RateLimitExceeded) -> JSONResponse:
        request_id = getattr(request.state, "request_id", None)
        return JSONResponse(
            status_code=429,
            content={
                "error": {
                    "code": "rate_limit_exceeded",
                    "message": "Too many requests. Please slow down and try again.",
                    "request_id": request_id,
                    "details": {"limit": str(exc.detail)},
                }
            },
        )

    app.add_middleware(SlowAPIMiddleware)
    return limiter
