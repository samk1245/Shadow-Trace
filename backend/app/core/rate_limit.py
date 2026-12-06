"""Sliding-window API rate-limiting middleware backed by Redis or in-memory storage."""

from __future__ import annotations

import math
import time

import limits
import limits.storage
import limits.strategies
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from app.core.config import Settings
from app.core.logging import get_logger

logger = get_logger(__name__)


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window rate limiter with automatic Redis-to-memory fallback."""

    def __init__(self, settings: Settings) -> None:
        self.limit_spec = settings.RATE_LIMIT_DEFAULT
        self.limit_item = limits.parse(self.limit_spec)
        self._memory_storage = limits.storage.MemoryStorage()
        self._memory_limiter = limits.strategies.MovingWindowRateLimiter(self._memory_storage)

        self._primary_storage = self._memory_storage
        self._primary_limiter = self._memory_limiter
        self._using_redis = False

        if settings.REDIS_URL:
            try:
                redis_storage = limits.storage.storage_from_string(settings.REDIS_URL)
                self._primary_storage = redis_storage
                self._primary_limiter = limits.strategies.MovingWindowRateLimiter(redis_storage)
                self._using_redis = True
            except Exception as exc:
                logger.warning("rate_limit_redis_init_failed", error=str(exc))

    def check_hit(self, client_key: str, endpoint_key: str) -> tuple[bool, int, int]:
        """Consume one request slot and return (allowed, remaining, reset_seconds)."""
        try:
            allowed = self._primary_limiter.hit(self.limit_item, client_key, endpoint_key)
            stats = self._primary_limiter.get_window_stats(
                self.limit_item, client_key, endpoint_key
            )
            remaining = max(0, int(stats.remaining))
            reset_seconds = max(1, math.ceil(stats.reset_time - time.time()))
            return allowed, remaining, reset_seconds
        except Exception as exc:
            if self._using_redis:
                logger.warning("rate_limit_redis_fallback", error=str(exc))
                self._using_redis = False
                self._primary_storage = self._memory_storage
                self._primary_limiter = self._memory_limiter
            allowed = self._memory_limiter.hit(self.limit_item, client_key, endpoint_key)
            stats = self._memory_limiter.get_window_stats(
                self.limit_item, client_key, endpoint_key
            )
            remaining = max(0, int(stats.remaining))
            reset_seconds = max(1, math.ceil(stats.reset_time - time.time()))
            return allowed, remaining, reset_seconds


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Enforce sliding-window rate limits across all non-preflight API routes."""

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        if request.method == "OPTIONS":
            return await call_next(request)

        limiter: SlidingWindowRateLimiter | None = getattr(
            request.app.state, "rate_limiter", None
        )
        if limiter is None:
            return await call_next(request)

        client_ip = request.client.host if request.client and request.client.host else "unknown"
        endpoint_key = request.url.path or "/"
        allowed, remaining, reset_seconds = limiter.check_hit(client_ip, endpoint_key)

        if not allowed:
            request_id = getattr(request.state, "request_id", None)
            return JSONResponse(
                status_code=429,
                headers={
                    "Retry-After": str(reset_seconds),
                    "X-RateLimit-Limit": str(limiter.limit_item.amount),
                    "X-RateLimit-Remaining": "0",
                },
                content={
                    "error": {
                        "code": "rate_limit_exceeded",
                        "message": "Too many requests. Please slow down and try again.",
                        "request_id": request_id,
                        "details": {"limit": limiter.limit_spec},
                    }
                },
            )

        response = await call_next(request)
        response.headers.setdefault("X-RateLimit-Limit", str(limiter.limit_item.amount))
        response.headers.setdefault("X-RateLimit-Remaining", str(remaining))
        return response


def register_rate_limiting(app: FastAPI, settings: Settings) -> SlidingWindowRateLimiter:
    """Attach the sliding-window rate limiter instance and middleware to FastAPI."""
    limiter = SlidingWindowRateLimiter(settings)
    app.state.rate_limiter = limiter
    app.add_middleware(RateLimitMiddleware)
    return limiter
