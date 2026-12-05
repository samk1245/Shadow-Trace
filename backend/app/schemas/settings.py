"""Pydantic v2 schemas for workspace settings, RBAC members, and audit logs."""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, EmailStr, Field

from app.core.rbac import RoleName
from app.schemas.auth import WorkspaceSummary
from app.schemas.common import PaginationMeta


class WorkspaceUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    account_type: Literal["individual", "business"] | None = None


class MemberAddRequest(BaseModel):
    email: EmailStr
    role: Literal["admin", "analyst", "viewer"] = "analyst"


class MemberUpdateRequest(BaseModel):
    role: RoleName


class WorkspaceMemberItem(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    email: EmailStr
    full_name: str
    role: RoleName
    is_active: bool
    joined_at: datetime
    last_login_at: datetime | None


class IntegrationStatus(BaseModel):
    virustotal_configured: bool
    urlhaus_configured: bool
    llm_configured: bool
    redis_configured: bool


class RoleCapabilityItem(BaseModel):
    role: RoleName
    level: int
    summary: str
    permissions: list[str]


class WorkspaceSettingsResponse(BaseModel):
    workspace: WorkspaceSummary
    current_role: RoleName
    member_count: int
    active_session_count: int
    integrations: IntegrationStatus
    rbac_roles: list[RoleCapabilityItem]


class AuditLogItem(BaseModel):
    id: uuid.UUID
    workspace_id: uuid.UUID | None
    actor_user_id: uuid.UUID | None
    actor_email: str | None = None
    action: str
    resource_type: str
    resource_id: str | None
    ip_address: str | None
    user_agent: str | None
    status: Literal["success", "failure", "denied"]
    details: dict[str, Any]
    created_at: datetime


class AuditLogListResponse(BaseModel):
    items: list[AuditLogItem]
    pagination: PaginationMeta
