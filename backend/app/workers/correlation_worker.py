"""Background threat correlation and posture scoring worker."""

from __future__ import annotations

import asyncio
import contextlib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.logging import get_logger
from app.models.auth import Workspace
from app.services.correlation import correlate_workspace_threats

logger = get_logger(__name__)


@dataclass(slots=True)
class WorkerSweepStats:
    """In-memory operational snapshot for background correlation sweeps."""

    enabled: bool = False
    running: bool = False
    interval_seconds: int = 300
    sweeps_completed: int = 0
    last_sweep_at: datetime | None = None
    last_workspaces_scanned: int = 0
    last_incidents_created: int = 0
    last_incidents_updated: int = 0
    last_error: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "running": self.running,
            "interval_seconds": self.interval_seconds,
            "sweeps_completed": self.sweeps_completed,
            "last_sweep_at": self.last_sweep_at.isoformat() if self.last_sweep_at else None,
            "last_workspaces_scanned": self.last_workspaces_scanned,
            "last_incidents_created": self.last_incidents_created,
            "last_incidents_updated": self.last_incidents_updated,
            "last_error": self.last_error,
        }


async def run_all_workspaces_sweep(session_factory: async_sessionmaker) -> dict[str, int]:
    """Execute one correlation + posture sweep across every workspace in the database."""
    workspaces_scanned = 0
    incidents_created = 0
    incidents_updated = 0

    async with session_factory() as db:
        workspace_ids = (await db.scalars(select(Workspace.id))).all()
        for ws_id in workspace_ids:
            summary = await correlate_workspace_threats(db, workspace_id=ws_id)
            workspaces_scanned += 1
            incidents_created += summary.incidents_created
            incidents_updated += summary.incidents_updated
        await db.commit()

    return {
        "workspaces_scanned": workspaces_scanned,
        "incidents_created": incidents_created,
        "incidents_updated": incidents_updated,
    }


class WorkspaceSweepManager:
    """Lifecycle-managed asyncio background worker for periodic workspace correlation."""

    def __init__(self, *, enabled: bool = False, interval_seconds: int = 300) -> None:
        self.stats = WorkerSweepStats(
            enabled=enabled,
            running=False,
            interval_seconds=interval_seconds,
        )
        self._stop_event = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    async def run_once(self, session_factory: async_sessionmaker) -> dict[str, int]:
        """Run a single sweep immediately and update runtime telemetry."""
        try:
            result = await run_all_workspaces_sweep(session_factory)
            self.stats.sweeps_completed += 1
            self.stats.last_sweep_at = datetime.now(UTC)
            self.stats.last_workspaces_scanned = result["workspaces_scanned"]
            self.stats.last_incidents_created = result["incidents_created"]
            self.stats.last_incidents_updated = result["incidents_updated"]
            self.stats.last_error = None
            return result
        except Exception as exc:  # pragma: no cover - defensive runtime safeguard
            self.stats.last_error = f"{type(exc).__name__}: {exc}"
            logger.warning("background_correlation_sweep_failed", error=self.stats.last_error)
            return {
                "workspaces_scanned": 0,
                "incidents_created": 0,
                "incidents_updated": 0,
            }

    async def _loop(self, session_factory: async_sessionmaker) -> None:
        self.stats.running = True
        try:
            while not self._stop_event.is_set():
                try:
                    await asyncio.wait_for(
                        self._stop_event.wait(),
                        timeout=float(self.stats.interval_seconds),
                    )
                    break
                except TimeoutError:
                    await self.run_once(session_factory)
        finally:
            self.stats.running = False

    def start(self, session_factory: async_sessionmaker) -> None:
        """Start background sweep loop if enabled and not already running."""
        if not self.stats.enabled or self._task is not None:
            return
        self._stop_event.clear()
        self._task = asyncio.create_task(
            self._loop(session_factory),
            name="shadowtrace-correlation-sweep",
        )
        logger.info(
            "background_correlation_worker_started",
            interval_seconds=self.stats.interval_seconds,
        )

    async def stop(self) -> None:
        """Signal loop termination and await clean shutdown."""
        if self._task is None:
            return
        self._stop_event.set()
        self._task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await self._task
        self._task = None
        self.stats.running = False
        logger.info("background_correlation_worker_stopped")
