"""Pydantic v2 schemas for Phase 8 Incidents, ReportLab PDFs, Notifications, and AI Assistant."""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas.common import PaginationMeta


class IncidentLinkedIoc(BaseModel):
    indicator_id: uuid.UUID
    ioc_type: str
    ioc_value: str
    severity: str
    is_confirmed_malicious: bool
    link_reason: str


class SecurityIncidentItem(BaseModel):
    id: uuid.UUID
    workspace_id: uuid.UUID
    title: str
    description: str
    severity: Literal["low", "medium", "high", "critical"]
    status: Literal["open", "investigating", "mitigated", "closed"]
    correlation_key: str | None = None
    risk_score: int = Field(ge=0, le=100)
    linked_ioc_count: int = 0
    recommendations: list[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime
    resolved_at: datetime | None = None


class SecurityIncidentDetail(SecurityIncidentItem):
    evidence: dict[str, Any] | list[Any] = Field(default_factory=dict)
    linked_iocs: list[IncidentLinkedIoc] = Field(default_factory=list)


class IncidentCreateRequest(BaseModel):
    title: str = Field(min_length=4, max_length=255)
    description: str = Field(min_length=8, max_length=4000)
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    risk_score: int = Field(default=60, ge=0, le=100)
    recommendations: list[str] = Field(default_factory=list, max_length=12)
    indicator_ids: list[uuid.UUID] = Field(default_factory=list, max_length=30)


class IncidentUpdateRequest(BaseModel):
    status: Literal["open", "investigating", "mitigated", "closed"] | None = None
    severity: Literal["low", "medium", "high", "critical"] | None = None
    description: str | None = Field(default=None, min_length=8, max_length=4000)
    recommendations: list[str] | None = Field(default=None, max_length=12)


class IncidentLinkIocsRequest(BaseModel):
    indicator_ids: list[uuid.UUID] = Field(min_length=1, max_length=30)
    link_reason: str = Field(
        default="Manually linked during triage",
        min_length=2,
        max_length=255,
    )


class IncidentListResponse(BaseModel):
    items: list[SecurityIncidentItem]
    pagination: PaginationMeta


class ReportSummaryItem(BaseModel):
    incident_id: uuid.UUID
    title: str
    severity: Literal["low", "medium", "high", "critical"]
    status: Literal["open", "investigating", "mitigated", "closed"]
    risk_score: int
    linked_ioc_count: int
    pdf_download_path: str
    created_at: datetime
    updated_at: datetime


class ReportListResponse(BaseModel):
    reports: list[ReportSummaryItem]


class NotificationItem(BaseModel):
    id: uuid.UUID
    workspace_id: uuid.UUID
    incident_id: uuid.UUID | None = None
    title: str
    message: str
    severity: Literal["info", "warning", "high", "critical"]
    category: str
    is_read: bool
    read_at: datetime | None = None
    created_at: datetime


class NotificationListResponse(BaseModel):
    items: list[NotificationItem]
    unread_count: int


class AssistantHistoryTurn(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=4000)


class AssistantChatRequest(BaseModel):
    message: str = Field(min_length=2, max_length=4000)
    context_type: Literal["workspace", "url", "file", "email", "login", "incident"] = "workspace"
    context_id: uuid.UUID | None = None
    history: list[AssistantHistoryTurn] = Field(default_factory=list, max_length=12)


class AssistantCitation(BaseModel):
    record_type: str
    record_id: str
    label: str
    detail: str


class AssistantChatResponse(BaseModel):
    reply: str
    mode: Literal["llm", "deterministic_fallback"]
    model: str
    grounded_context_type: str
    grounded_context_id: str | None = None
    citations: list[AssistantCitation] = Field(default_factory=list)
    recommended_steps: list[str] = Field(default_factory=list)
    created_at: datetime
