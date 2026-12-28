"""Threat analysis persistence models (URL, File, Email, and Login Logs)."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, Uuid, false, func, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, JSONBType, UUIDPrimaryKeyMixin


class UrlAnalysis(UUIDPrimaryKeyMixin, Base):
    """Persisted URL threat analysis result with explainable indicators."""

    __tablename__ = "url_analyses"
    __table_args__ = (
        Index("ix_url_analyses_ws_created", "workspace_id", "created_at"),
        Index("ix_url_analyses_ws_class", "workspace_id", "classification"),
    )

    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    submitted_url: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_url: Mapped[str] = mapped_column(Text, nullable=False)
    registered_domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    classification: Mapped[str] = mapped_column(String(32), nullable=False)
    ml_probability: Mapped[float | None] = mapped_column(Float, nullable=True)
    ml_model_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    intel_verdict: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unavailable", server_default="unavailable"
    )
    indicators: Mapped[list[dict[str, Any]] | dict[str, Any]] = mapped_column(
        JSONBType, nullable=False, default=list, server_default=text("'[]'")
    )
    redirect_chain: Mapped[list[Any]] = mapped_column(
        JSONBType, nullable=False, default=list, server_default=text("'[]'")
    )
    domain_age_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    has_https: Mapped[bool] = mapped_column(Boolean, nullable=False)
    is_shortener: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True,
    )


class FileAnalysis(UUIDPrimaryKeyMixin, Base):
    """Persisted non-executing static file analysis metadata and hash verdict."""

    __tablename__ = "file_analyses"
    __table_args__ = (
        Index("ix_file_analyses_ws_created", "workspace_id", "created_at"),
        Index("ix_file_analyses_ws_class", "workspace_id", "classification"),
    )

    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    sanitized_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    declared_extension: Mapped[str] = mapped_column(String(32), nullable=False)
    detected_mime: Mapped[str] = mapped_column(String(128), nullable=False)
    magic_type: Mapped[str] = mapped_column(String(128), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    md5_hash: Mapped[str | None] = mapped_column(String(32), nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    classification: Mapped[str] = mapped_column(String(32), nullable=False)
    intel_verdict: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unavailable", server_default="unavailable"
    )
    intel_detections: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    metadata_summary: Mapped[dict[str, Any]] = mapped_column(
        JSONBType, nullable=False, default=dict, server_default=text("'{}'")
    )
    indicators: Mapped[list[dict[str, Any]] | dict[str, Any]] = mapped_column(
        JSONBType, nullable=False, default=list, server_default=text("'[]'")
    )
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True,
    )


class EmailAnalysis(UUIDPrimaryKeyMixin, Base):
    """Persisted static email phishing, SPF/DKIM/DMARC, and spoofing analysis."""

    __tablename__ = "email_analyses"
    __table_args__ = (
        Index("ix_email_analyses_ws_created", "workspace_id", "created_at"),
        Index("ix_email_analyses_ws_class", "workspace_id", "classification"),
    )

    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    source_type: Mapped[str] = mapped_column(String(16), nullable=False)
    sender_display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sender_email: Mapped[str | None] = mapped_column(String(320), nullable=True, index=True)
    reply_to_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    return_path: Mapped[str | None] = mapped_column(String(320), nullable=True)
    subject: Mapped[str | None] = mapped_column(String(500), nullable=True)
    spf_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unknown", server_default="unknown"
    )
    dkim_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unknown", server_default="unknown"
    )
    dmarc_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unknown", server_default="unknown"
    )
    extracted_urls: Mapped[list[str]] = mapped_column(
        JSONBType, nullable=False, default=list, server_default=text("'[]'")
    )
    attachment_mentions: Mapped[list[str]] = mapped_column(
        JSONBType, nullable=False, default=list, server_default=text("'[]'")
    )
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    classification: Mapped[str] = mapped_column(String(32), nullable=False)
    indicators: Mapped[list[dict[str, Any]] | dict[str, Any]] = mapped_column(
        JSONBType, nullable=False, default=list, server_default=text("'[]'")
    )
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True,
    )


class LoginEvent(UUIDPrimaryKeyMixin, Base):
    """Persisted authentication log record and anomaly detection score."""

    __tablename__ = "login_events"
    __table_args__ = (
        Index("ix_login_events_ws_anom_created", "workspace_id", "is_anomalous", "created_at"),
        Index("ix_login_events_ws_batch", "workspace_id", "import_batch_id"),
    )

    workspace_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    uploaded_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    import_batch_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), nullable=False, index=True
    )
    event_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    username: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    source_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    country_code: Mapped[str | None] = mapped_column(String(8), nullable=True)
    city: Mapped[str | None] = mapped_column(String(120), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    failure_reason: Mapped[str | None] = mapped_column(String(128), nullable=True)
    anomaly_score: Mapped[float] = mapped_column(Float, nullable=False)
    is_anomalous: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false()
    )
    model_version: Mapped[str] = mapped_column(String(64), nullable=False)
    anomaly_reasons: Mapped[list[str]] = mapped_column(
        JSONBType, nullable=False, default=list, server_default=text("'[]'")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
