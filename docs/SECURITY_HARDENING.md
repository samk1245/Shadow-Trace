# ShadowTrace — Security & Production Hardening Checklist

## 1. Environment & Secret Management
- Set `APP_ENV=production` and `DEBUG=false` (enforced by `Settings.validate_production_posture` in `backend/app/core/config.py`, which disables `/docs`, `/redoc`, and `/openapi.json` automatically).
- Generate a unique `JWT_SECRET_KEY` (`>= 32` random bytes, recommended 64 bytes via `python -c "import secrets; print(secrets.token_urlsafe(64))"`). Startup fails immediately in `staging`/`production` if default or weak markers are present.
- Configure explicit `CORS_ORIGINS` origins (wildcard `*` is blocked in `staging`/`production`).
- Keep `VIRUSTOTAL_API_KEY`, `URLHAUS_AUTH_KEY`, and `LLM_API_KEY` exclusively server-side; `/api/settings` returns only boolean configuration flags.
- Structured logging (`structlog` with `LOG_FORMAT=json` in production) automatically redacts secret keys (`password`, `token`, `secret`, `api_key`, `authorization`, `cookie`).

## 2. Database, Cache & Transport Controls
- Use PostgreSQL 16 (`postgresql+psycopg://...`) with SSL/TLS (`sslmode=require`) in production rather than local SQLite.
- Run `alembic upgrade head` prior to worker startup.
- Configure authenticated Redis (`REDIS_URL=rediss://...`) for shared sliding-window rate limits (`RATE_LIMIT_DEFAULT`) and threat-intel response caching; if Redis goes offline, ShadowTrace automatically degrades to process-local memory storage.
- Terminate TLS at a reverse proxy (Caddy/Nginx/ALB) and set HSTS headers cleanly.

## 3. Defensive Analysis Boundaries
- **Zero File Execution:** Uploaded artifacts (`POST /api/analyze/file`) are streamed via `read_upload_bounded` up to `MAX_UPLOAD_SIZE_BYTES` (default 10 MB), inspected strictly via raw bytes, magic signatures, Shannon entropy, and `zipfile` metadata without disk execution or archive extraction.
- **SSRF Protection:** `network_safety.py` blocks private RFC-1918, loopback, link-local, carrier-grade NAT, multicast, and cloud metadata IPs (`169.254.169.254`), including obfuscated decimal/hex/octal/IPv6 forms and DNS resolution checks on every redirect hop (`follow_redirects=False`).
- **CSV & PDF Output Safety:** IOC CSV exports neutralize leading spreadsheet formula characters (`=`, `+`, `-`, `@`, `\t`, `\r`). ReportLab PDF generation XML-escapes every dynamic field via `xml.sax.saxutils.escape`.
- **HTML Email Safety:** `.eml` and pasted HTML messages are parsed with `html.parser.HTMLParser` without rendering scripts or external resources.

## 4. Identity, RBAC & Container Hardening
- Passwords hashed with Argon2id; refresh tokens stored hashed with JTI tracking and replay detection (reusing a rotated refresh token immediately revokes the session).
- Every query across URL, File, Email, Login, ThreatIndicator, SecurityIncident, Notification, and AuditLog tables filters by `workspace_id`.
- `backend/Dockerfile` creates and runs as unprivileged system user `shadowtrace`.
- Never mount `.env` or host Docker sockets into application containers.
