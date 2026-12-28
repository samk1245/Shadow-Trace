"""Authentication, workspace multi-tenancy, RBAC, and session ORM models."""

import uuid
from datetime import datetime

from typing import Any

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, UniqueConstraint, Uuid, false, func, text, true
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, JSONBType, TimestampMixin, UUIDPrimaryKeyMixin


DEFAULT_DASHBOARD_WIDGETS: list[dict[str, Any]] = [
    {"id": "kpi_strip", "label": "Security Telemetry KPIs", "enabled": True},
    {"id": "activity_trends", "label": "Activity Trends & Severity", "enabled": True},
    {"id": "engagement_distribution", "label": "Engagement & Event Distribution", "enabled": True},
    {"id": "verdict_launchpad", "label": "Verdict Breakdown & Quick Triage", "enabled": True},
    {"id": "recent_activity", "label": "Recent Incidents & IOCs", "enabled": True},
    {"id": "recent_records", "label": "Recently Accessed Records", "enabled": True},
]


class Workspace(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Multi-tenant workspace supporting individual and small-business teams."""

    __tablename__ = "workspaces"

    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(140), unique=True, nullable=False, index=True)
    account_type: Mapped[str] = mapped_column(String(24), nullable=False, default="individual")
    posture_score: Mapped[int | None] = mapped_column(Integer, nullable=True)

    members: Mapped[list["WorkspaceMember"]] = relationship(
        back_populates="workspace",
        cascade="all, delete-orphan",
    )


class User(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Registered platform user authenticated via Argon2id credentials."""

    __tablename__ = "users"

    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )
    is_verified: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    last_login_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    memberships: Mapped[list["WorkspaceMember"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
    )
    sessions: Mapped[list["UserSession"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
    )
    preference: Mapped["UserPreference | None"] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        uselist=False,
    )


class WorkspaceMember(UUIDPrimaryKeyMixin, Base):
    """Join record assigning a user's RBAC role within a workspace."""

    __tablename__ = "workspace_members"
    __table_args__ = (
        UniqueConstraint("workspace_id", "user_id", name="uq_workspace_members_workspace_user"),
    )

    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    role: Mapped[str] = mapped_column(String(24), nullable=False, default="owner")
    joined_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    workspace: Mapped["Workspace"] = relationship(back_populates="members")
    user: Mapped["User"] = relationship(back_populates="memberships")


class UserSession(UUIDPrimaryKeyMixin, Base):
    """Active and revoked refresh-token sessions enabling immediate revocation."""

    __tablename__ = "user_sessions"

    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    jti: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    refresh_token_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    device_label: Mapped[str | None] = mapped_column(String(120), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    user: Mapped["User"] = relationship(back_populates="sessions")


class UserPreference(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Persisted user profile metadata, UI preferences, and customizable dashboard layout."""

    __tablename__ = "user_preferences"

    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
        index=True,
    )
    job_title: Mapped[str | None] = mapped_column(String(100), nullable=True)
    timezone: Mapped[str] = mapped_column(
        String(64), nullable=False, default="UTC", server_default="UTC"
    )
    theme: Mapped[str] = mapped_column(
        String(16), nullable=False, default="dark", server_default="dark"
    )
    default_dashboard_days: Mapped[int] = mapped_column(
        Integer, nullable=False, default=14, server_default="14"
    )
    live_telemetry_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )
    notify_min_severity: Mapped[str] = mapped_column(
        String(16), nullable=False, default="info", server_default="info"
    )
    compact_tables: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    dashboard_widgets: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONBType,
        nullable=False,
        default=lambda: [dict(item) for item in DEFAULT_DASHBOARD_WIDGETS],
        server_default=text("'[]'"),
    )

    user: Mapped["User"] = relationship(back_populates="preference")
