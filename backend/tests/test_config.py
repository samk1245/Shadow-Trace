"""Unit tests for configuration security validation and log redaction."""

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.core.logging import redact_sensitive_fields


def test_development_defaults_load_safely() -> None:
    settings = Settings(APP_ENV="development")
    assert settings.APP_NAME == "ShadowTrace"
    assert settings.API_PREFIX == "/api"
    assert settings.is_sqlite is True
    assert settings.REDIS_URL is None


def test_production_rejects_default_or_short_jwt_secret() -> None:
    with pytest.raises(ValidationError, match="JWT_SECRET_KEY"):
        Settings(APP_ENV="production")

    with pytest.raises(ValidationError, match="JWT_SECRET_KEY"):
        Settings(APP_ENV="staging", JWT_SECRET_KEY="too-short-secret")


def test_production_rejects_wildcard_cors_and_debug() -> None:
    strong_secret = "a" * 48
    with pytest.raises(ValidationError, match="Wildcard CORS"):
        Settings(
            APP_ENV="production",
            JWT_SECRET_KEY=strong_secret,
            CORS_ORIGINS=["*"],
        )

    with pytest.raises(ValidationError, match="DEBUG must be false"):
        Settings(
            APP_ENV="production",
            JWT_SECRET_KEY=strong_secret,
            CORS_ORIGINS=["https://shadowtrace.example"],
            DEBUG=True,
        )


def test_production_valid_config_succeeds() -> None:
    settings = Settings(
        APP_ENV="production",
        JWT_SECRET_KEY="x" * 64,
        CORS_ORIGINS=["https://app.shadowtrace.local"],
        DATABASE_URL="postgresql+psycopg://user:pass@localhost:5432/shadowtrace",
    )
    assert settings.is_production is True
    assert settings.is_sqlite is False
    assert settings.sync_database_url.startswith("postgresql+psycopg://")


def test_log_redactor_masks_sensitive_keys() -> None:
    payload = {
        "event": "auth_attempt",
        "username": "analyst@example.com",
        "password": "super-secret-password",
        "api_key": "vt-key-1234",
        "Authorization": "Bearer abc.def.ghi",
    }
    sanitized = redact_sensitive_fields(None, "info", payload)
    assert sanitized["username"] == "analyst@example.com"
    assert sanitized["password"] == "[REDACTED]"
    assert sanitized["api_key"] == "[REDACTED]"
    assert sanitized["Authorization"] == "[REDACTED]"
