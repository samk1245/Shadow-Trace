# ShadowTrace REST API Reference

All routes are served under `/api` unless noted. Protected endpoints require:
- `Authorization: Bearer <access_token>`
- Optional `X-Workspace-ID: <workspace_uuid>` (defaults to the user's primary workspace when omitted)

Every error returns the standardized JSON envelope:
```json
{
  "error": {
    "code": "string",
    "message": "string",
    "request_id": "string | null",
    "details": {}
  }
}
```

---

## System & Health
- `GET /api/health` — Service liveness, version, environment, and platform phase.
- `GET /api/ready` — Database and Redis readiness probe (`200` ready / `503` degraded).
- `GET /api/system/architecture` — Active security controls and module operational status.
- `GET /api/system/ml-models` — Active status, feature count, and benchmark metrics for URL XGBoost and Login Isolation Forest models.
- `GET /api/system/workers` — Operational lifecycle and sweep telemetry for the background workspace correlation worker.

## Authentication & Sessions (`/api/auth`)
- `POST /api/auth/register` — Register user (Argon2id hash) + create initial workspace (`owner`).
- `POST /api/auth/login` — Issue JWT access token + rotating refresh token.
- `POST /api/auth/refresh` — Rotate refresh token (replay detection revokes session family).
- `POST /api/auth/logout` / `POST /api/auth/logout-all` — Revoke current or all sessions.
- `GET /api/auth/me` — Active user, workspace, role, and memberships.
- `POST /api/auth/switch-workspace` — Issue workspace-scoped token pair for another membership.
- `GET /api/auth/sessions` / `DELETE /api/auth/sessions/{session_id}` — List or revoke active sessions.
- `POST /api/auth/change-password` — Verify current password, update Argon2id hash, revoke other sessions.

## Workspace & RBAC Settings (`/api/settings`)
Role hierarchy: `viewer (1) < analyst (2) < admin (3) < owner (4)`.
- `GET /api/settings` — Workspace metadata, integration configuration booleans (never raw secrets), and RBAC matrix.
- `PATCH /api/settings/workspace` (`admin+`) — Update workspace name or account type.
- `GET /api/settings/members` / `POST /api/settings/members` (`admin+`) / `PATCH /api/settings/members/{id}` (`owner`) / `DELETE /api/settings/members/{id}` (`admin+`).
- `GET /api/settings/audit-logs` (`admin+`) — Paginated, filterable append-only security audit ledger.

## Threat Analysis Engines (`/api/analyze`)
Submissions require `analyst+`; history/detail reads allow `viewer+`.
- `POST /api/analyze/url` — Lexical analysis, SSRF-safe redirect inspection, RDAP age, external threat intel, XGBoost inference, IOC upsert, and correlation.
- `POST /api/analyze/url/batch` — Batch inspect up to 20 deduplicated URLs safely with per-item error isolation and aggregated verdict counts.
- `GET /api/analyze/url/history` & `GET /api/analyze/url/{analysis_id}`
- `POST /api/analyze/file` — Multipart zero-execution static inspection (magic bytes, SHA-256/MD5, entropy, macros/scripts/archives, hash intel).
- `GET /api/analyze/file/history` & `GET /api/analyze/file/{analysis_id}`
- `POST /api/analyze/email` — Raw email text/header phishing inspection.
- `POST /api/analyze/email/eml` — Multipart `.eml`/`.txt` RFC-5322 inspection.
- `GET /api/analyze/email/history` & `GET /api/analyze/email/{analysis_id}`
- `POST /api/analyze/login-logs` — Multipart CSV ingestion (`timestamp, username, source_ip, status`), Pandas feature pipeline, Isolation Forest scoring.
- `GET /api/analyze/login-logs/batches` & `GET /api/analyze/login-logs/batches/{batch_id}`
- `GET /api/analyze/login-logs/events` — Paginated login events (`batch_id`, `anomalous_only`, `username` filters).

## Dashboard, IOCs & Correlation (`/api/dashboard`, `/api/threats`)
- `GET /api/dashboard/overview` — Real-time Security Posture Score (`0–100`), scan totals, 14-day activity trends, severity distribution, recent incidents/IOCs, ML model telemetry.
- `GET /api/threats` — Search/filter/paginate IOCs (`q`, `ioc_type`, `severity`, `source`, `confirmed_only`, `date_from`, `date_to`).
- `GET /api/threats/lookup` — Cross-module pivot search across IOCs, URLs, Files, Emails, Login Events, and Security Incidents.
- `POST /api/threats` (`analyst+`) — Create or merge a manual IOC.
- `POST /api/threats/import` (`analyst+`) — Bulk import mixed IOC lines or structured items with automatic type inference (`ip`, `domain`, `url`, `email`, `sha256`).
- `PATCH /api/threats/{indicator_id}` (`analyst+`) — Update severity, tags, notes, or confirmation flag.
- `DELETE /api/threats/{indicator_id}` (`admin+`) — Remove IOC.
- `GET /api/threats/export?format=csv|json` — Audit-logged IOC export with CSV formula neutralization.
- `GET /api/threats/graph` — Workspace-incident-module-IOC node/edge topology for 3D/2D visualization.
- `POST /api/threats/correlate` (`analyst+`) — Trigger Threat Correlation Engine across workspace records.

## Incidents, PDF Reports, Notifications & AI Assistant
- `GET /api/incidents` / `POST /api/incidents` (`analyst+`) / `GET /api/incidents/{id}` / `PATCH /api/incidents/{id}` (`analyst+`).
- `POST /api/incidents/{id}/iocs` (`analyst+`) / `DELETE /api/incidents/{id}/iocs/{indicator_id}` (`analyst+`) — Link or unlink workspace IOCs during incident triage.
- `GET /api/reports` — List workspace incidents ready for PDF generation.
- `GET /api/reports/workspace/pdf` — Download sanitized Executive Workspace Security Posture PDF brief (audit-logged).
- `GET /api/reports/{incident_id}/pdf` — Download sanitized ReportLab PDF investigation brief (audit-logged).
- `GET /api/notifications` / `PATCH /api/notifications/{id}/read` / `POST /api/notifications/read-all`.
- `POST /api/assistant/chat` — Grounded AI Security Assistant (`workspace`, `url`, `file`, `email`, `login`, or `incident` context) using external LLM when configured or deterministic local rule engine fallback.
