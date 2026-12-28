"""Pydantic v2 schemas for Activity Monitoring, Global Search, Search History, and Recent Records."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.common import PaginationMeta

ActivityCategory = Literal["url", "file", "email", "login", "ioc", "incident", "audit"]
RecentEntityType = Literal["url", "file", "email", "login", "ioc", "incident"]
RiskLevel = Literal["high", "medium", "low", "info"]


class ActivityEventItem(BaseModel):
    id: str
    entity_type: ActivityCategory
    entity_id: str
    title: str
    detail: str
    verdict_or_severity: str
    risk_level: RiskLevel
    actor_email: str | None = None
    timestamp: datetime


class ActivityFeedResponse(BaseModel):
    items: list[ActivityEventItem]
    counts_by_category: dict[str, int]
    pagination: PaginationMeta


class RecentRecordCreateRequest(BaseModel):
    entity_type: RecentEntityType
    entity_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=255)
    subtitle: str = Field(default="", max_length=300)
    verdict_or_severity: str = Field(default="info", max_length=32)


class RecentRecordItem(BaseModel):
    id: uuid.UUID
    entity_type: RecentEntityType
    entity_id: str
    title: str
    subtitle: str
    verdict_or_severity: str
    accessed_at: datetime


class RecentRecordListResponse(BaseModel):
    items: list[RecentRecordItem]


class GlobalSearchMatch(BaseModel):
    module: ActivityCategory
    record_id: str
    title: str
    subtitle: str
    verdict_or_severity: str
    timestamp: datetime


class GlobalSearchResponse(BaseModel):
    query: str
    total_matches: int
    matches_by_module: dict[str, int]
    matches: list[GlobalSearchMatch]


class SearchHistoryItem(BaseModel):
    id: uuid.UUID
    query: str
    scope: str
    result_count: int
    created_at: datetime


class SearchHistoryListResponse(BaseModel):
    items: list[SearchHistoryItem]
