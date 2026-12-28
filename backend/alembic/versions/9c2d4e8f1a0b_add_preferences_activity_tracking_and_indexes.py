"""add_preferences_activity_tracking_and_indexes

Revision ID: 9c2d4e8f1a0b
Revises: 54819a1155a1
Create Date: 2026-12-28 21:15:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "9c2d4e8f1a0b"
down_revision: str | Sequence[str] | None = "54819a1155a1"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    json_type = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")

    op.create_table(
        "user_preferences",
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("job_title", sa.String(length=100), nullable=True),
        sa.Column("timezone", sa.String(length=64), server_default="UTC", nullable=False),
        sa.Column("theme", sa.String(length=16), server_default="dark", nullable=False),
        sa.Column("default_dashboard_days", sa.Integer(), server_default="14", nullable=False),
        sa.Column(
            "live_telemetry_enabled", sa.Boolean(), server_default=sa.true(), nullable=False
        ),
        sa.Column(
            "notify_min_severity", sa.String(length=16), server_default="info", nullable=False
        ),
        sa.Column("compact_tables", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("dashboard_widgets", json_type, server_default=sa.text("'[]'"), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_user_preferences_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_user_preferences")),
        sa.UniqueConstraint("user_id", name=op.f("uq_user_preferences_user_id")),
    )
    op.create_index("ix_user_preferences_user_id", "user_preferences", ["user_id"], unique=True)

    op.create_table(
        "search_history",
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("query", sa.String(length=256), nullable=False),
        sa.Column("scope", sa.String(length=32), server_default="global", nullable=False),
        sa.Column("result_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["workspace_id"],
            ["workspaces.id"],
            name=op.f("fk_search_history_workspace_id_workspaces"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_search_history_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_search_history")),
    )
    op.create_index("ix_search_history_workspace_id", "search_history", ["workspace_id"])
    op.create_index("ix_search_history_user_id", "search_history", ["user_id"])
    op.create_index("ix_search_history_created_at", "search_history", ["created_at"])
    op.create_index(
        "ix_search_history_ws_user_created",
        "search_history",
        ["workspace_id", "user_id", "created_at"],
    )

    op.create_table(
        "recent_record_accesses",
        sa.Column("workspace_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("entity_type", sa.String(length=24), nullable=False),
        sa.Column("entity_id", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("subtitle", sa.String(length=300), server_default="", nullable=False),
        sa.Column("verdict_or_severity", sa.String(length=32), server_default="info", nullable=False),
        sa.Column(
            "accessed_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["workspace_id"],
            ["workspaces.id"],
            name=op.f("fk_recent_record_accesses_workspace_id_workspaces"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_recent_record_accesses_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_recent_record_accesses")),
        sa.UniqueConstraint(
            "workspace_id",
            "user_id",
            "entity_type",
            "entity_id",
            name="uq_recent_record_ws_user_entity",
        ),
    )
    op.create_index("ix_recent_record_accesses_workspace_id", "recent_record_accesses", ["workspace_id"])
    op.create_index("ix_recent_record_accesses_user_id", "recent_record_accesses", ["user_id"])
    op.create_index("ix_recent_record_accesses_accessed_at", "recent_record_accesses", ["accessed_at"])
    op.create_index(
        "ix_recent_record_ws_user_accessed",
        "recent_record_accesses",
        ["workspace_id", "user_id", "accessed_at"],
    )

    # Composite performance indexes for hot workspace-scoped queries
    op.create_index("ix_url_analyses_ws_created", "url_analyses", ["workspace_id", "created_at"])
    op.create_index("ix_url_analyses_ws_class", "url_analyses", ["workspace_id", "classification"])
    op.create_index("ix_file_analyses_ws_created", "file_analyses", ["workspace_id", "created_at"])
    op.create_index("ix_file_analyses_ws_class", "file_analyses", ["workspace_id", "classification"])
    op.create_index("ix_email_analyses_ws_created", "email_analyses", ["workspace_id", "created_at"])
    op.create_index("ix_email_analyses_ws_class", "email_analyses", ["workspace_id", "classification"])
    op.create_index(
        "ix_login_events_ws_anom_created",
        "login_events",
        ["workspace_id", "is_anomalous", "created_at"],
    )
    op.create_index("ix_login_events_ws_batch", "login_events", ["workspace_id", "import_batch_id"])
    op.create_index(
        "ix_threat_indicators_ws_sev_seen",
        "threat_indicators",
        ["workspace_id", "severity", "last_seen_at"],
    )
    op.create_index(
        "ix_security_incidents_ws_status_created",
        "security_incidents",
        ["workspace_id", "status", "created_at"],
    )
    op.create_index(
        "ix_notifications_ws_user_read_created",
        "notifications",
        ["workspace_id", "user_id", "is_read", "created_at"],
    )
    op.create_index("ix_audit_logs_ws_created", "audit_logs", ["workspace_id", "created_at"])
    op.create_index("ix_audit_logs_ws_status", "audit_logs", ["workspace_id", "status"])


def downgrade() -> None:
    op.drop_index("ix_audit_logs_ws_status", table_name="audit_logs")
    op.drop_index("ix_audit_logs_ws_created", table_name="audit_logs")
    op.drop_index("ix_notifications_ws_user_read_created", table_name="notifications")
    op.drop_index("ix_security_incidents_ws_status_created", table_name="security_incidents")
    op.drop_index("ix_threat_indicators_ws_sev_seen", table_name="threat_indicators")
    op.drop_index("ix_login_events_ws_batch", table_name="login_events")
    op.drop_index("ix_login_events_ws_anom_created", table_name="login_events")
    op.drop_index("ix_email_analyses_ws_class", table_name="email_analyses")
    op.drop_index("ix_email_analyses_ws_created", table_name="email_analyses")
    op.drop_index("ix_file_analyses_ws_class", table_name="file_analyses")
    op.drop_index("ix_file_analyses_ws_created", table_name="file_analyses")
    op.drop_index("ix_url_analyses_ws_class", table_name="url_analyses")
    op.drop_index("ix_url_analyses_ws_created", table_name="url_analyses")

    op.drop_index("ix_recent_record_ws_user_accessed", table_name="recent_record_accesses")
    op.drop_index("ix_recent_record_accesses_accessed_at", table_name="recent_record_accesses")
    op.drop_index("ix_recent_record_accesses_user_id", table_name="recent_record_accesses")
    op.drop_index("ix_recent_record_accesses_workspace_id", table_name="recent_record_accesses")
    op.drop_table("recent_record_accesses")

    op.drop_index("ix_search_history_ws_user_created", table_name="search_history")
    op.drop_index("ix_search_history_created_at", table_name="search_history")
    op.drop_index("ix_search_history_user_id", table_name="search_history")
    op.drop_index("ix_search_history_workspace_id", table_name="search_history")
    op.drop_table("search_history")

    op.drop_index("ix_user_preferences_user_id", table_name="user_preferences")
    op.drop_table("user_preferences")
