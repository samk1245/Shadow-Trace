"""Async SQLAlchemy engine factory, session dependency, and readiness probe."""

from collections.abc import AsyncIterator
from typing import Any

from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import StaticPool

from app.core.config import Settings


def _enable_sqlite_foreign_keys(engine: AsyncEngine) -> None:
    """Ensure SQLite connections enforce ON DELETE CASCADE and FK integrity."""

    @event.listens_for(engine.sync_engine, "connect")
    def _set_sqlite_pragma(dbapi_connection: Any, _connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def create_engine_for_settings(settings: Settings) -> AsyncEngine:
    """Build an async SQLAlchemy engine tuned for PostgreSQL or SQLite dev/test."""
    kwargs: dict[str, Any] = {
        "echo": settings.DB_ECHO,
    }
    if settings.is_sqlite:
        kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" in settings.DATABASE_URL:
            kwargs["poolclass"] = StaticPool
    else:
        kwargs["pool_size"] = settings.DB_POOL_SIZE
        kwargs["max_overflow"] = settings.DB_MAX_OVERFLOW
        kwargs["pool_pre_ping"] = True

    engine = create_async_engine(settings.DATABASE_URL, **kwargs)
    if settings.is_sqlite:
        _enable_sqlite_foreign_keys(engine)
    return engine


def create_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Create an async session factory bound to the given engine."""
    return async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


async def check_database_health(engine: AsyncEngine) -> tuple[bool, str | None]:
    """Verify database connectivity with a lightweight SELECT 1 probe."""
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True, None
    except Exception as exc:
        return False, str(exc)


async def get_db_session_from_factory(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    """Yield an async database session with guaranteed cleanup."""
    async with session_factory() as session:
        yield session
