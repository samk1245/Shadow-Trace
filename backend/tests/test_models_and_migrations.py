"""Tests for all 12 ORM domain tables, Alembic migrations, and SQLite FK cascades."""

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text

import app.models  # noqa: F401
from app.db.base import Base

EXPECTED_TABLES = {
    "workspaces",
    "users",
    "user_preferences",
    "workspace_members",
    "user_sessions",
    "url_analyses",
    "file_analyses",
    "email_analyses",
    "login_events",
    "threat_indicators",
    "security_incidents",
    "incident_indicator_links",
    "notifications",
    "audit_logs",
    "search_history",
    "recent_record_accesses",
}


def test_metadata_registers_all_schema_tables() -> None:
    assert EXPECTED_TABLES.issubset(set(Base.metadata.tables.keys()))


def test_alembic_upgrade_downgrade_upgrade_cycle(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "alembic_cycle.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")

    # Clear cached settings so Alembic env picks up monkeypatched DATABASE_URL.
    from app.core.config import get_settings

    get_settings.cache_clear()
    try:
        backend_root = Path(__file__).resolve().parents[1]
        cfg = Config(str(backend_root / "alembic.ini"))
        cfg.set_main_option("script_location", str(backend_root / "alembic"))
        cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file.as_posix()}")

        command.upgrade(cfg, "head")
        sync_engine = create_engine(f"sqlite:///{db_file.as_posix()}")
        with sync_engine.connect() as conn:
            tables = set(inspect(conn).get_table_names())
            assert EXPECTED_TABLES.issubset(tables)

            # Verify SQLite FK cascade works when foreign_keys pragma is enabled.
            conn.execute(text("PRAGMA foreign_keys=ON"))
            ws_id = "11111111111111111111111111111111"
            user_id = "22222222222222222222222222222222"
            mem_id = "33333333333333333333333333333333"
            conn.execute(
                text(
                    "INSERT INTO workspaces (id, name, slug, account_type) "
                    "VALUES (:id, 'Test WS', 'test-ws', 'individual')"
                ),
                {"id": ws_id},
            )
            conn.execute(
                text(
                    "INSERT INTO users (id, email, full_name, password_hash) "
                    "VALUES (:id, 'fk@example.com', 'FK Tester', '$argon2id$dummy')"
                ),
                {"id": user_id},
            )
            conn.execute(
                text(
                    "INSERT INTO workspace_members (id, workspace_id, user_id, role) "
                    "VALUES (:id, :ws, :usr, 'owner')"
                ),
                {"id": mem_id, "ws": ws_id, "usr": user_id},
            )
            conn.execute(text("DELETE FROM workspaces WHERE id = :id"), {"id": ws_id})
            remaining_members = conn.execute(
                text("SELECT COUNT(*) FROM workspace_members WHERE id = :id"),
                {"id": mem_id},
            ).scalar_one()
            assert remaining_members == 0
            conn.commit()
        sync_engine.dispose()

        command.downgrade(cfg, "base")
        sync_engine = create_engine(f"sqlite:///{db_file.as_posix()}")
        with sync_engine.connect() as conn:
            remaining = set(inspect(conn).get_table_names())
            assert not (EXPECTED_TABLES & remaining)
        sync_engine.dispose()

        command.upgrade(cfg, "head")
    finally:
        get_settings.cache_clear()
