"""Pydantic v2 schemas for Phase 5 Login Anomaly Detection and Phase 6 ML telemetry."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.common import PaginationMeta


class LoginEventResult(BaseModel):
    id: uuid.UUID
    import_batch_id: uuid.UUID
    event_timestamp: datetime
    username: str
    source_ip: str
    country_code: str | None = None
    city: str | None = None
    user_agent: str | None = None
    status: Literal["success", "failed", "mfa_challenge"]
    failure_reason: str | None = None
    anomaly_score: float = Field(ge=0.0, le=1.0)
    is_anomalous: bool
    model_version: str
    anomaly_reasons: list[str]
    created_at: datetime


class LoginBatchSummary(BaseModel):
    import_batch_id: uuid.UUID
    total_events: int
    anomalous_events: int
    failed_events: int
    unique_users: int
    unique_ips: int
    model_version: str
    max_anomaly_score: float
    created_at: datetime


class LoginLogAnalyzeResponse(BaseModel):
    batch: LoginBatchSummary
    events: list[LoginEventResult]
    explanation: str
    recommended_action: str


class LoginEventListResponse(BaseModel):
    items: list[LoginEventResult]
    pagination: PaginationMeta


class LoginBatchListResponse(BaseModel):
    batches: list[LoginBatchSummary]
