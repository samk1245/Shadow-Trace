"""Shared API schemas for health, readiness, pagination, and architecture status."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: Literal["ok"]
    app: str
    version: str
    environment: str
    phase: str
    timestamp: datetime


class DependencyStatus(BaseModel):
    status: Literal["healthy", "unhealthy", "not_configured"]
    driver: str | None = None
    detail: str | None = None


class ReadinessResponse(BaseModel):
    status: Literal["ready", "degraded"]
    database: DependencyStatus
    redis: DependencyStatus
    timestamp: datetime


class ModulePhaseStatus(BaseModel):
    id: str
    name: str
    route_prefix: str
    target_phase: int
    status: Literal["active", "scaffolded", "planned"]
    summary: str


class ArchitectureStatusResponse(BaseModel):
    platform: str
    version: str
    current_phase: int
    phase_name: str
    security_controls: list[str]
    modules: list[ModulePhaseStatus]


class PaginationMeta(BaseModel):
    page: int = Field(ge=1)
    page_size: int = Field(ge=1, le=200)
    total_items: int = Field(ge=0)
    total_pages: int = Field(ge=0)


class ErrorDetail(BaseModel):
    code: str
    message: str
    request_id: str | None = None
    details: Any = None


class ErrorEnvelope(BaseModel):
    error: ErrorDetail
