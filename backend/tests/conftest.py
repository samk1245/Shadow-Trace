"""Pytest fixtures for ShadowTrace Phase 1 backend verification."""

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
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
    )


@pytest.fixture
def client(test_settings: Settings) -> Iterator[TestClient]:
    """Yield a FastAPI TestClient running full application lifespan."""
    app = create_app(settings_override=test_settings)
    with TestClient(app) as test_client:
        yield test_client
