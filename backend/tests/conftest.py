"""Pytest fixtures for ShadowTrace backend verification."""

import asyncio
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

import app.models  # noqa: F401
from app.core.config import Settings
from app.db.base import Base
from app.main import create_app


@pytest.fixture
def test_settings() -> Settings:
    """Provide isolated in-memory test settings."""
    return Settings(
        APP_ENV="test",
        DATABASE_URL="sqlite+aiosqlite:///:memory:",
        REDIS_URL=None,
        LOG_LEVEL="WARNING",
        RATE_LIMIT_DEFAULT="1000/minute",
        JWT_SECRET_KEY="test-jwt-secret-key-at-least-thirty-two-bytes-long",
    )


@pytest.fixture
def client(test_settings: Settings) -> Iterator[TestClient]:
    """Yield a FastAPI TestClient running full lifespan and initialized DB tables."""
    app = create_app(settings_override=test_settings)
    with TestClient(app) as test_client:
        async def _create_schema() -> None:
            async with app.state.engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

        asyncio.run(_create_schema())
        yield test_client
