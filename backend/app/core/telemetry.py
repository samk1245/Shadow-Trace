"""In-process API observability, latency tracking, and sanitized error ring-buffer."""

from __future__ import annotations

from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from threading import Lock
import time
from typing import Any

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware


@dataclass(slots=True)
class RecordedErrorEvent:
    timestamp: str
    request_id: str | None
    method: str
    path: str
    status_code: int
    latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "request_id": self.request_id,
            "method": self.method,
            "path": self.path,
            "status_code": self.status_code,
            "latency_ms": round(self.latency_ms, 2),
        }


class RuntimeTelemetryCollector:
    """Thread-safe ring-buffer metrics collector without persisting secrets or PII."""

    def __init__(self, *, max_latency_samples: int = 500, max_errors: int = 40) -> None:
        self._lock = Lock()
        self.started_at = datetime.now(UTC)
        self._started_monotonic = time.monotonic()
        self.total_requests = 0
        self.requests_2xx = 0
        self.requests_3xx = 0
        self.requests_4xx = 0
        self.requests_5xx = 0
        self._latencies_ms: deque[float] = deque(maxlen=max_latency_samples)
        self._recent_errors: deque[RecordedErrorEvent] = deque(maxlen=max_errors)

    def record(
        self,
        *,
        method: str,
        path: str,
        status_code: int,
        latency_ms: float,
        request_id: str | None,
    ) -> None:
        with self._lock:
            self.total_requests += 1
            if 200 <= status_code < 300:
                self.requests_2xx += 1
            elif 300 <= status_code < 400:
                self.requests_3xx += 1
            elif 400 <= status_code < 500:
                self.requests_4xx += 1
            elif status_code >= 500:
                self.requests_5xx += 1

            self._latencies_ms.append(latency_ms)

            if status_code >= 400:
                self._recent_errors.appendleft(
                    RecordedErrorEvent(
                        timestamp=datetime.now(UTC).isoformat(),
                        request_id=request_id,
                        method=method[:12],
                        path=path[:180],
                        status_code=status_code,
                        latency_ms=latency_ms,
                    )
                )

    def snapshot(self, *, include_recent_errors: bool = False) -> dict[str, Any]:
        with self._lock:
            uptime_seconds = max(0, int(time.monotonic() - self._started_monotonic))
            samples = sorted(self._latencies_ms)
            if samples:
                avg_ms = sum(samples) / len(samples)
                p50_ms = samples[int(0.50 * (len(samples) - 1))]
                p95_ms = samples[int(0.95 * (len(samples) - 1))]
            else:
                avg_ms = 0.0
                p50_ms = 0.0
                p95_ms = 0.0

            error_total = self.requests_4xx + self.requests_5xx
            error_rate_pct = (
                round((error_total / self.total_requests) * 100.0, 2)
                if self.total_requests > 0
                else 0.0
            )
            server_error_rate_pct = (
                round((self.requests_5xx / self.total_requests) * 100.0, 2)
                if self.total_requests > 0
                else 0.0
            )

            data: dict[str, Any] = {
                "started_at": self.started_at.isoformat(),
                "uptime_seconds": uptime_seconds,
                "total_requests": self.total_requests,
                "status_breakdown": {
                    "2xx": self.requests_2xx,
                    "3xx": self.requests_3xx,
                    "4xx": self.requests_4xx,
                    "5xx": self.requests_5xx,
                },
                "error_rate_pct": error_rate_pct,
                "server_error_rate_pct": server_error_rate_pct,
                "latency_ms": {
                    "avg": round(avg_ms, 2),
                    "p50": round(p50_ms, 2),
                    "p95": round(p95_ms, 2),
                    "sample_count": len(samples),
                },
                "recent_errors_accessible": include_recent_errors,
                "recent_errors": (
                    [item.to_dict() for item in self._recent_errors]
                    if include_recent_errors
                    else []
                ),
            }
            return data


class TelemetryMiddleware(BaseHTTPMiddleware):
    """Measure API request latency and record sanitized status telemetry."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        start = time.perf_counter()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
            return response
        finally:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            collector: RuntimeTelemetryCollector | None = getattr(
                request.app.state, "telemetry", None
            )
            if collector is not None and request.url.path.startswith("/api"):
                collector.record(
                    method=request.method,
                    path=request.url.path,
                    status_code=status_code,
                    latency_ms=elapsed_ms,
                    request_id=getattr(request.state, "request_id", None),
                )
