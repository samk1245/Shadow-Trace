"""Validated application configuration loaded from environment variables."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEFAULT_INSECURE_JWT_MARKERS = {
    "replace-with-a-64-byte-cryptographic-random-secret-before-production",
    "changeme",
    "secret",
    "dev-secret",
}


class Settings(BaseSettings):
    """Typed runtime configuration for ShadowTrace."""

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    APP_NAME: str = "ShadowTrace"
    APP_ENV: Literal["development", "test", "staging", "production"] = "development"
    APP_VERSION: str = "0.1.0"
    DEBUG: bool = False
    API_PREFIX: str = "/api"
    LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    LOG_FORMAT: Literal["console", "json"] = "console"

    BACKEND_HOST: str = "0.0.0.0"
    BACKEND_PORT: int = 8000
    CORS_ORIGINS: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"]
    )

    DATABASE_URL: str = "sqlite+aiosqlite:///./shadowtrace_dev.db"
    DB_ECHO: bool = False
    DB_POOL_SIZE: int = Field(default=10, ge=1, le=100)
    DB_MAX_OVERFLOW: int = Field(default=20, ge=0, le=100)

    REDIS_URL: str | None = None

    JWT_SECRET_KEY: SecretStr = SecretStr(
        "replace-with-a-64-byte-cryptographic-random-secret-before-production"
    )
    JWT_ALGORITHM: Literal["HS256", "HS384", "HS512"] = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=15, ge=5, le=120)
    REFRESH_TOKEN_EXPIRE_DAYS: int = Field(default=7, ge=1, le=90)

    RATE_LIMIT_DEFAULT: str = "120/minute"
    MAX_UPLOAD_SIZE_BYTES: int = Field(default=10 * 1024 * 1024, ge=1024, le=50 * 1024 * 1024)

    VIRUSTOTAL_API_KEY: SecretStr | None = None
    URLHAUS_AUTH_KEY: SecretStr | None = None
    LLM_API_BASE_URL: str | None = None
    LLM_API_KEY: SecretStr | None = None
    LLM_MODEL: str = "gpt-4o-mini"
    EXTERNAL_API_TIMEOUT_SECONDS: float = Field(default=8.0, ge=1.0, le=30.0)
    ENABLE_BACKGROUND_WORKERS: bool = False
    WORKER_SWEEP_INTERVAL_SECONDS: int = Field(default=300, ge=15, le=86400)

    @field_validator("API_PREFIX")
    @classmethod
    def normalize_api_prefix(cls, value: str) -> str:
        """Ensure API prefix always starts with a single leading slash without trailing slash."""
        cleaned = "/" + value.strip("/")
        return "" if cleaned == "/" else cleaned

    @field_validator("REDIS_URL", "LLM_API_BASE_URL", mode="before")
    @classmethod
    def empty_string_to_none(cls, value: object) -> object:
        """Normalize blank environment strings to None."""
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @model_validator(mode="after")
    def validate_production_posture(self) -> "Settings":
        """Enforce strict security defaults outside local development and test runs."""
        if self.APP_ENV in {"staging", "production"}:
            secret = self.JWT_SECRET_KEY.get_secret_value().strip()
            if len(secret) < 32 or secret.lower() in _DEFAULT_INSECURE_JWT_MARKERS:
                raise ValueError(
                    "JWT_SECRET_KEY must be a unique >=32-character secret in staging/production."
                )
            if "*" in self.CORS_ORIGINS:
                raise ValueError("Wildcard CORS origins are disallowed in staging/production.")
            if self.DEBUG:
                raise ValueError("DEBUG must be false in staging/production.")
        return self

    @property
    def is_production(self) -> bool:
        return self.APP_ENV == "production"

    @property
    def is_sqlite(self) -> bool:
        return self.DATABASE_URL.startswith("sqlite")

    @property
    def database_driver(self) -> str:
        return self.DATABASE_URL.split("://", 1)[0]

    @property
    def sync_database_url(self) -> str:
        """Return a synchronous SQLAlchemy URL suitable for Alembic migrations."""
        url = self.DATABASE_URL
        if url.startswith("sqlite+aiosqlite://"):
            return url.replace("sqlite+aiosqlite://", "sqlite://", 1)
        if url.startswith("postgresql+asyncpg://"):
            return url.replace("postgresql+asyncpg://", "postgresql+psycopg://", 1)
        return url


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
