"""Pydantic v2 schemas for Phase 7 Dashboard Overview, Threat Correlation, and IOC Management."""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas.common import PaginationMeta


class ThreatIndicatorItem(BaseModel):
    id: uuid.UUID
    workspace_id: uuid.UUID
    ioc_type: Literal["url", "domain", "ip", "sha256", "email"]
    ioc_value: str
    category: str
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float = Field(ge=0.0, le=1.0)
    source: Literal["ml_prediction", "static_heuristic", "external_intel", "manual_ioc"]
    is_confirmed_malicious: bool
    tags: list[str]
    notes: str | None = None
    first_seen_at: datetime
    last_seen_at: datetime


class ThreatIndicatorCreateRequest(BaseModel):
    ioc_type: Literal["url", "domain", "ip", "sha256", "email"]
    ioc_value: str = Field(min_length=2, max_length=2048)
    category: str = Field(default="manual_indicator", min_length=2, max_length=64)
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    is_confirmed_malicious: bool = False
    tags: list[str] = Field(default_factory=list, max_length=12)
    notes: str | None = Field(default=None, max_length=1000)


class ThreatIndicatorUpdateRequest(BaseModel):
    severity: Literal["low", "medium", "high", "critical"] | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    is_confirmed_malicious: bool | None = None
    tags: list[str] | None = Field(default=None, max_length=12)
    notes: str | None = Field(default=None, max_length=1000)


class ThreatIndicatorListResponse(BaseModel):
    items: list[ThreatIndicatorItem]
    pagination: PaginationMeta


class ThreatGraphNode(BaseModel):
    id: str
    label: str
    node_type: Literal["workspace", "incident", "ioc", "module"]
    subtype: str
    severity: Literal["low", "medium", "high", "critical", "info"] = "info"
    risk_score: int | None = None


class ThreatGraphEdge(BaseModel):
    source: str
    target: str
    relation: str


class ThreatGraphResponse(BaseModel):
    nodes: list[ThreatGraphNode]
    edges: list[ThreatGraphEdge]


class CorrelationRunResponse(BaseModel):
    incidents_created: int
    incidents_updated: int
    links_created: int
    notifications_created: int
    posture_score: int


class DashboardModuleCounts(BaseModel):
    url_scans: int
    file_scans: int
    email_scans: int
    login_events: int
    anomalous_logins: int
    total_iocs: int
    confirmed_malicious_iocs: int
    open_incidents: int
    unread_notifications: int


class ClassificationBreakdown(BaseModel):
    benign: int
    suspicious: int
    malicious: int


class SeverityBreakdown(BaseModel):
    low: int
    medium: int
    high: int
    critical: int


class ActivityTrendPoint(BaseModel):
    date: str
    url: int
    file: int
    email: int
    login_anomalies: int


class DashboardIncidentPreview(BaseModel):
    id: uuid.UUID
    title: str
    severity: Literal["low", "medium", "high", "critical"]
    status: Literal["open", "investigating", "mitigated", "closed"]
    risk_score: int
    created_at: datetime


class OperatorActivityItem(BaseModel):
    user_id: uuid.UUID
    full_name: str
    email: str
    scan_count: int


class EngagementMetrics(BaseModel):
    total_scans_in_window: int = 0
    previous_window_scans: int = 0
    activity_delta_pct: float = 0.0
    active_operators_in_window: int = 0
    total_workspace_members: int = 0
    avg_risk_score: float = 0.0
    flagged_verdict_rate_pct: float = 0.0
    resolution_rate_pct: float = 0.0
    scans_per_operator: list[OperatorActivityItem] = Field(default_factory=list)


class EventDistributionItem(BaseModel):
    category: str
    label: str
    count: int


class DashboardOverviewResponse(BaseModel):
    workspace_id: uuid.UUID
    window_start: str | None = None
    window_end: str | None = None
    posture_score: int = Field(ge=0, le=100)
    posture_grade: Literal["Strong", "Guarded", "Elevated", "Critical"]
    posture_factors: list[str]
    module_counts: DashboardModuleCounts
    classification_totals: ClassificationBreakdown
    severity_distribution: SeverityBreakdown
    activity_trend: list[ActivityTrendPoint]
    event_distribution: list[EventDistributionItem] = Field(default_factory=list)
    engagement_metrics: EngagementMetrics = Field(default_factory=EngagementMetrics)
    recent_incidents: list[DashboardIncidentPreview]
    recent_iocs: list[ThreatIndicatorItem]
    ml_models: dict[str, Any]


class ThreatLookupMatch(BaseModel):
    module: Literal["ioc", "incident", "url", "file", "email", "login"]
    record_id: str
    title: str
    subtitle: str
    severity_or_verdict: str
    timestamp: datetime


class ThreatLookupResponse(BaseModel):
    query: str
    total_matches: int
    matches_by_module: dict[str, int]
    matches: list[ThreatLookupMatch]


class ThreatBulkImportItem(BaseModel):
    ioc_value: str = Field(min_length=2, max_length=2048)
    ioc_type: Literal["auto", "url", "domain", "ip", "sha256", "email"] = "auto"
    category: str | None = Field(default=None, max_length=64)
    severity: Literal["low", "medium", "high", "critical"] | None = None
    tags: list[str] | None = Field(default=None, max_length=12)
    notes: str | None = Field(default=None, max_length=1000)
    is_confirmed_malicious: bool | None = None


class ThreatBulkImportRequest(BaseModel):
    raw_lines: str | None = Field(default=None, max_length=65536)
    items: list[ThreatBulkImportItem] = Field(default_factory=list, max_length=200)
    default_category: str = Field(default="imported_intel", min_length=2, max_length=64)
    default_severity: Literal["low", "medium", "high", "critical"] = "high"
    default_confidence: float = Field(default=0.82, ge=0.0, le=1.0)
    is_confirmed_malicious: bool = False
    tags: list[str] = Field(default_factory=lambda: ["imported"], max_length=12)
    run_correlation: bool = True


class ThreatBulkImportResponse(BaseModel):
    imported_count: int
    skipped_count: int
    skipped_values: list[str] = Field(default_factory=list)
    indicators: list[ThreatIndicatorItem]
