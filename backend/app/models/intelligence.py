"""Threat indicator (IOC) and correlated security incident ORM models."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, Uuid, false, func, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, JSONBType, TimestampMixin, UUIDPrimaryKeyMixin


class IncidentIndicatorLink(Base):
    """Many-to-many link associating security incidents with threat indicators."""

    __tablename__ = "incident_indicator_links"

    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("security_incidents.id", ondelete="CASCADE"),
        primary_key=True,
    )
    indicator_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("threat_indicators.id", ondelete="CASCADE"),
        primary_key=True,
    )
    link_reason: Mapped[str] = mapped_column(String(255), nullable=False, default="")

    incident: Mapped["SecurityIncident"] = relationship(back_populates="indicator_links")
    indicator: Mapped["ThreatIndicator"] = relationship(back_populates="incident_links")


class ThreatIndicator(UUIDPrimaryKeyMixin, Base):
    """Centralized IOC registry scoped by workspace."""

    __tablename__ = "threat_indicators"
    __table_args__ = (
        UniqueConstraint(
            "workspace_id",
            "ioc_type",
            "ioc_value",
            name="uq_threat_indicators_workspace_type_value",
        ),
        Index("ix_threat_indicators_ws_sev_seen", "workspace_id", "severity", "last_seen_at"),
    )

    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    ioc_type: Mapped[str] = mapped_column(String(24), nullable=False)
    ioc_value: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    is_confirmed_malicious: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    tags: Mapped[list[str]] = mapped_column(
        JSONBType, nullable=False, default=list, server_default=text("'[]'")
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    incident_links: Mapped[list["IncidentIndicatorLink"]] = relationship(
        back_populates="indicator",
        cascade="all, delete-orphan",
    )


class SecurityIncident(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Correlated security incident unifying signals across analysis modules."""

    __tablename__ = "security_incidents"
    __table_args__ = (
        Index("ix_security_incidents_ws_status_created", "workspace_id", "status", "created_at"),
    )

    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open")
    correlation_key: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    evidence: Mapped[dict[str, Any] | list[Any]] = mapped_column(
        JSONBType, nullable=False, default=dict, server_default=text("'{}'")
    )
    recommendations: Mapped[list[str]] = mapped_column(
        JSONBType, nullable=False, default=list, server_default=text("'[]'")
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    indicator_links: Mapped[list["IncidentIndicatorLink"]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
    )
