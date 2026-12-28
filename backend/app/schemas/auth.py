"""Pydantic v2 request and response schemas for Phase 2 authentication and sessions."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.core.rbac import RoleName


class RegisterRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=10, max_length=128)
    account_type: Literal["individual", "business"] = "individual"
    workspace_name: str | None = Field(default=None, min_length=2, max_length=120)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class RefreshTokenRequest(BaseModel):
    refresh_token: str = Field(min_length=16, max_length=4096)


class LogoutRequest(BaseModel):
    refresh_token: str | None = Field(default=None, min_length=16, max_length=4096)


class SwitchWorkspaceRequest(BaseModel):
    workspace_id: uuid.UUID


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=10, max_length=128)


class UserSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: EmailStr
    full_name: str
    is_active: bool
    is_verified: bool
    last_login_at: datetime | None
    created_at: datetime


class WorkspaceSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    slug: str
    account_type: Literal["individual", "business"]
    posture_score: int | None
    created_at: datetime


class WorkspaceMembershipSummary(BaseModel):
    workspace: WorkspaceSummary
    role: RoleName
    joined_at: datetime


class TokenBundle(BaseModel):
    access_token: str
    refresh_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int


class AuthResponse(BaseModel):
    user: UserSummary
    active_workspace: WorkspaceSummary
    active_role: RoleName
    workspaces: list[WorkspaceMembershipSummary]
    tokens: TokenBundle


class UserMeResponse(BaseModel):
    user: UserSummary
    active_workspace: WorkspaceSummary
    active_role: RoleName
    workspaces: list[WorkspaceMembershipSummary]


class SessionItem(BaseModel):
    id: uuid.UUID
    ip_address: str | None
    user_agent: str | None
    device_label: str | None
    is_current: bool
    is_active: bool
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None


class SessionsListResponse(BaseModel):
    sessions: list[SessionItem]


class UpdateProfileRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    job_title: str | None = Field(default=None, max_length=100)
    timezone: str | None = Field(default=None, min_length=2, max_length=64)


class DashboardWidgetPreference(BaseModel):
    id: Literal[
        "kpi_strip",
        "activity_trends",
        "engagement_distribution",
        "verdict_launchpad",
        "recent_activity",
        "recent_records",
    ]
    label: str = Field(min_length=2, max_length=80)
    enabled: bool = True


class UserPreferencesResponse(BaseModel):
    job_title: str | None = None
    timezone: str = "UTC"
    theme: Literal["dark", "light"] = "dark"
    default_dashboard_days: Literal[7, 14, 30, 90] = 14
    live_telemetry_enabled: bool = True
    notify_min_severity: Literal["info", "warning", "high", "critical"] = "info"
    compact_tables: bool = False
    dashboard_widgets: list[DashboardWidgetPreference]


class UserPreferencesUpdateRequest(BaseModel):
    job_title: str | None = Field(default=None, max_length=100)
    timezone: str | None = Field(default=None, min_length=2, max_length=64)
    theme: Literal["dark", "light"] | None = None
    default_dashboard_days: Literal[7, 14, 30, 90] | None = None
    live_telemetry_enabled: bool | None = None
    notify_min_severity: Literal["info", "warning", "high", "critical"] | None = None
    compact_tables: bool | None = None
    dashboard_widgets: list[DashboardWidgetPreference] | None = Field(
        default=None, min_length=1, max_length=12
    )


class MessageResponse(BaseModel):
    message: str
