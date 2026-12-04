"""FastAPI dependency providers for settings, database sessions, and optional Redis."""

from collections.abc import AsyncIterator

import redis.asyncio as aioredis
from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.db.session import get_db_session_from_factory


def get_app_settings(request: Request) -> Settings:
    """Return the active Settings instance attached to the FastAPI app state."""
    return request.app.state.settings


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    """Provide an isolated async SQLAlchemy session for the current request."""
    session_factory = request.app.state.session_factory
    async for session in get_db_session_from_factory(session_factory):
        yield session


async def check_redis_health(settings: Settings) -> tuple[str, str | None]:
    """Check Redis connectivity if REDIS_URL is configured."""
    if not settings.REDIS_URL:
        return "not_configured", "REDIS_URL is not configured; using in-memory fallback."

    client = aioredis.from_url(
        settings.REDIS_URL,
        socket_connect_timeout=1.5,
        socket_timeout=1.5,
    )
    try:
        await client.ping()
        return "healthy", None
    except Exception as exc:
        return "unhealthy", str(exc)
    finally:
        await client.aclose()
