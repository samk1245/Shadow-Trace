# ShadowTrace — Database Schema Specification

All persistent records reside in PostgreSQL 16 (managed via SQLAlchemy 2.x async ORM and Alembic migrations). UUID primary keys (`uuid`) and timezone-aware UTC timestamps (`timestamptz`) are used consistently across all tables.

## Entity Relationship Overview

```
workspaces 1---* workspace_members *---1 users
workspaces 1---* url_analyses
workspaces 1---* file_analyses
workspaces 1---* email_analyses
workspaces 1---* login_events
workspaces 1---* threat_indicators *---* security_incidents (via incident_indicator_links)
workspaces 1---* notifications
workspaces 1---* audit_logs
users      1---* user_sessions
```

## Table Definitions

### 1. `workspaces`
Supports individual accounts and small-business multi-user workspaces.
- `id` `UUID PK`
- `name` `VARCHAR(120) NOT NULL`
- `slug` `VARCHAR(140) UNIQUE NOT NULL`
- `account_type` `VARCHAR(24) NOT NULL` (`individual` | `business`)
- `posture_score` `INTEGER NULL` (`0–100`)
- `created_at`, `updated_at` `TIMESTAMPTZ NOT NULL`

### 2. `users`
- `id` `UUID PK`
- `email` `VARCHAR(320) UNIQUE NOT NULL` (indexed)
- `full_name` `VARCHAR(120) NOT NULL`
- `password_hash` `VARCHAR(255) NOT NULL` (Argon2id)
- `is_active` `BOOLEAN NOT NULL DEFAULT TRUE`
- `is_verified` `BOOLEAN NOT NULL DEFAULT FALSE`
- `last_login_at` `TIMESTAMPTZ NULL`
- `created_at`, `updated_at` `TIMESTAMPTZ NOT NULL`

### 3. `workspace_members`
- `id` `UUID PK`
- `workspace_id` `UUID FK -> workspaces.id ON DELETE CASCADE`
- `user_id` `UUID FK -> users.id ON DELETE CASCADE`
- `role` `VARCHAR(24) NOT NULL` (`owner` | `admin` | `analyst` | `viewer`)
- `joined_at` `TIMESTAMPTZ NOT NULL`
- `UNIQUE (workspace_id, user_id)`

### 4. `user_sessions`
Tracks active refresh tokens and enables immediate session revocation.
- `id` `UUID PK`
- `user_id` `UUID FK -> users.id ON DELETE CASCADE`
- `jti` `VARCHAR(64) UNIQUE NOT NULL`
- `refresh_token_hash` `VARCHAR(255) NOT NULL`
- `ip_address` `VARCHAR(45) NULL`
- `user_agent` `VARCHAR(512) NULL`
- `device_label` `VARCHAR(120) NULL`
- `expires_at` `TIMESTAMPTZ NOT NULL`
- `revoked_at` `TIMESTAMPTZ NULL`
- `created_at` `TIMESTAMPTZ NOT NULL`

### 5. `url_analyses`
- `id` `UUID PK`
- `workspace_id` `UUID FK -> workspaces.id ON DELETE CASCADE`
- `user_id` `UUID FK -> users.id ON DELETE SET NULL`
- `submitted_url` `TEXT NOT NULL`
- `normalized_url` `TEXT NOT NULL`
- `registered_domain` `VARCHAR(255) NOT NULL` (indexed)
- `risk_score` `INTEGER NOT NULL` (`0–100`)
- `classification` `VARCHAR(32) NOT NULL` (`benign` | `suspicious` | `malicious`)
- `ml_probability` `FLOAT NULL`
- `ml_model_version` `VARCHAR(64) NULL`
- `intel_verdict` `VARCHAR(32) NOT NULL DEFAULT 'unavailable'`
- `indicators` `JSONB NOT NULL` (structured feature & heuristic hits)
- `redirect_chain` `JSONB NOT NULL DEFAULT '[]'`
- `domain_age_days` `INTEGER NULL`
- `has_https` `BOOLEAN NOT NULL`
- `is_shortener` `BOOLEAN NOT NULL DEFAULT FALSE`
- `explanation` `TEXT NOT NULL`
- `recommended_action` `TEXT NOT NULL`
- `created_at` `TIMESTAMPTZ NOT NULL` (indexed)

### 6. `file_analyses`
- `id` `UUID PK`
- `workspace_id` `UUID FK -> workspaces.id ON DELETE CASCADE`
- `user_id` `UUID FK -> users.id ON DELETE SET NULL`
- `original_filename` `VARCHAR(255) NOT NULL`
- `sanitized_filename` `VARCHAR(255) NOT NULL`
- `declared_extension` `VARCHAR(32) NOT NULL`
- `detected_mime` `VARCHAR(128) NOT NULL`
- `magic_type` `VARCHAR(128) NOT NULL`
- `file_size_bytes` `BIGINT NOT NULL`
- `sha256_hash` `CHAR(64) NOT NULL` (indexed)
- `md5_hash` `CHAR(32) NULL`
- `risk_score` `INTEGER NOT NULL` (`0–100`)
- `classification` `VARCHAR(32) NOT NULL`
- `intel_verdict` `VARCHAR(32) NOT NULL DEFAULT 'unavailable'`
- `intel_detections` `INTEGER NOT NULL DEFAULT 0`
- `metadata_summary` `JSONB NOT NULL`
- `indicators` `JSONB NOT NULL`
- `explanation` `TEXT NOT NULL`
- `recommended_action` `TEXT NOT NULL`
- `created_at` `TIMESTAMPTZ NOT NULL`

### 7. `email_analyses`
- `id` `UUID PK`
- `workspace_id` `UUID FK -> workspaces.id ON DELETE CASCADE`
- `user_id` `UUID FK -> users.id ON DELETE SET NULL`
- `source_type` `VARCHAR(16) NOT NULL` (`paste` | `eml`)
- `sender_display_name` `VARCHAR(255) NULL`
- `sender_email` `VARCHAR(320) NULL` (indexed)
- `reply_to_email` `VARCHAR(320) NULL`
- `return_path` `VARCHAR(320) NULL`
- `subject` `VARCHAR(500) NULL`
- `spf_status` `VARCHAR(32) NOT NULL DEFAULT 'unknown'`
- `dkim_status` `VARCHAR(32) NOT NULL DEFAULT 'unknown'`
- `dmarc_status` `VARCHAR(32) NOT NULL DEFAULT 'unknown'`
- `extracted_urls` `JSONB NOT NULL DEFAULT '[]'`
- `attachment_mentions` `JSONB NOT NULL DEFAULT '[]'`
- `risk_score` `INTEGER NOT NULL` (`0–100`)
- `classification` `VARCHAR(32) NOT NULL`
- `indicators` `JSONB NOT NULL`
- `explanation` `TEXT NOT NULL`
- `recommended_action` `TEXT NOT NULL`
- `created_at` `TIMESTAMPTZ NOT NULL`

### 8. `login_events`
- `id` `UUID PK`
- `workspace_id` `UUID FK -> workspaces.id ON DELETE CASCADE`
- `uploaded_by_user_id` `UUID FK -> users.id ON DELETE SET NULL`
- `import_batch_id` `UUID NOT NULL` (indexed)
- `event_timestamp` `TIMESTAMPTZ NOT NULL` (indexed)
- `username` `VARCHAR(255) NOT NULL` (indexed)
- `source_ip` `VARCHAR(45) NOT NULL` (indexed)
- `country_code` `VARCHAR(8) NULL`
- `city` `VARCHAR(120) NULL`
- `user_agent` `VARCHAR(512) NULL`
- `status` `VARCHAR(24) NOT NULL` (`success` | `failed` | `mfa_challenge`)
- `failure_reason` `VARCHAR(128) NULL`
- `anomaly_score` `FLOAT NOT NULL`
- `is_anomalous` `BOOLEAN NOT NULL DEFAULT FALSE`
- `model_version` `VARCHAR(64) NOT NULL`
- `anomaly_reasons` `JSONB NOT NULL DEFAULT '[]'`
- `created_at` `TIMESTAMPTZ NOT NULL`

### 9. `threat_indicators`
Central IOC registry connecting entities across modules.
- `id` `UUID PK`
- `workspace_id` `UUID FK -> workspaces.id ON DELETE CASCADE`
- `created_by_user_id` `UUID FK -> users.id ON DELETE SET NULL`
- `ioc_type` `VARCHAR(24) NOT NULL` (`url` | `domain` | `ip` | `sha256` | `email`)
- `ioc_value` `TEXT NOT NULL`
- `category` `VARCHAR(64) NOT NULL`
- `severity` `VARCHAR(16) NOT NULL` (`low` | `medium` | `high` | `critical`)
- `confidence` `FLOAT NOT NULL` (`0.0–1.0`)
- `source` `VARCHAR(32) NOT NULL` (`ml_prediction` | `static_heuristic` | `external_intel` | `manual_ioc`)
- `is_confirmed_malicious` `BOOLEAN NOT NULL DEFAULT FALSE`
- `tags` `JSONB NOT NULL DEFAULT '[]'`
- `notes` `TEXT NULL`
- `first_seen_at`, `last_seen_at` `TIMESTAMPTZ NOT NULL`
- `UNIQUE (workspace_id, ioc_type, ioc_value)`

### 10. `security_incidents` & `incident_indicator_links`
- `id` `UUID PK`
- `workspace_id` `UUID FK -> workspaces.id ON DELETE CASCADE`
- `owner_user_id` `UUID FK -> users.id ON DELETE SET NULL`
- `title` `VARCHAR(255) NOT NULL`
- `description` `TEXT NOT NULL`
- `severity` `VARCHAR(16) NOT NULL` (`low` | `medium` | `high` | `critical`)
- `status` `VARCHAR(24) NOT NULL` (`open` | `investigating` | `mitigated` | `closed`)
- `correlation_key` `VARCHAR(255) NULL` (indexed)
- `risk_score` `INTEGER NOT NULL` (`0–100`)
- `evidence` `JSONB NOT NULL`
- `recommendations` `JSONB NOT NULL`
- `created_at`, `updated_at`, `resolved_at` `TIMESTAMPTZ`
- `incident_indicator_links`: `incident_id` FK, `indicator_id` FK, `link_reason` `VARCHAR(255)`, composite PK `(incident_id, indicator_id)`.

### 11. `notifications`
- `id` `UUID PK`
- `workspace_id` `UUID FK -> workspaces.id ON DELETE CASCADE`
- `user_id` `UUID FK -> users.id ON DELETE CASCADE`
- `incident_id` `UUID FK -> security_incidents.id ON DELETE SET NULL`
- `title` `VARCHAR(200) NOT NULL`
- `message` `TEXT NOT NULL`
- `severity` `VARCHAR(16) NOT NULL` (`info` | `warning` | `high` | `critical`)
- `category` `VARCHAR(64) NOT NULL`
- `is_read` `BOOLEAN NOT NULL DEFAULT FALSE`
- `read_at` `TIMESTAMPTZ NULL`
- `created_at` `TIMESTAMPTZ NOT NULL`

### 12. `audit_logs`
Append-only security event ledger.
- `id` `UUID PK`
- `workspace_id` `UUID FK -> workspaces.id ON DELETE SET NULL`
- `actor_user_id` `UUID FK -> users.id ON DELETE SET NULL`
- `action` `VARCHAR(100) NOT NULL` (indexed)
- `resource_type` `VARCHAR(64) NOT NULL`
- `resource_id` `VARCHAR(64) NULL`
- `ip_address` `VARCHAR(45) NULL`
- `user_agent` `VARCHAR(512) NULL`
- `status` `VARCHAR(24) NOT NULL` (`success` | `failure` | `denied`)
- `details` `JSONB NOT NULL DEFAULT '{}'`
- `created_at` `TIMESTAMPTZ NOT NULL` (indexed)
