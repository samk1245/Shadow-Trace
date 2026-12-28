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

## System, Health & Observability
- `GET /api/health` — Service liveness, version, environment, and platform phase.
- `GET /api/ready` — Database and Redis readiness probe (`200` ready / `503` degraded).
- `GET /api/system/architecture` — Active security controls and module operational status.
- `GET /api/system/ml-models` — Active status, feature count, and benchmark metrics for URL XGBoost and Login Isolation Forest models.
- `GET /api/system/workers` — Operational lifecycle and sweep telemetry for the background workspace correlation worker.
- `GET /api/system/health-metrics` — Authenticated live system health: DB query latency (ms), uptime, total requests, 2xx/3xx/4xx/5xx breakdown, p50/p95 latency, worker & ML status, and sanitized recent API error log (`owner`/`admin` only).

## Authentication, Profile & Preferences (`/api/auth`)
- `POST /api/auth/register` — Register user (Argon2id hash) + create initial workspace (`owner`).
- `POST /api/auth/login` — Issue JWT access token + rotating refresh token.
- `POST /api/auth/refresh` — Rotate refresh token (replay detection revokes session family).
- `POST /api/auth/logout` / `POST /api/auth/logout-all` — Revoke current or all sessions.
- `GET /api/auth/me` — Active user, workspace, role, and memberships.
- `PATCH /api/auth/me` — Update operator `full_name`, `job_title`, and `timezone` (audit-logged).
- `GET /api/auth/preferences` — Retrieve persisted operator preferences and customizable dashboard widget layout.
- `PATCH /api/auth/preferences` — Persist `theme`, `default_dashboard_days`, `live_telemetry_enabled`, `notify_min_severity`, `compact_tables`, `job_title`, `timezone`, and `dashboard_widgets` (audit-logged).
- `POST /api/auth/switch-workspace` — Issue workspace-scoped token pair for another membership.
- `GET /api/auth/sessions` / `DELETE /api/auth/sessions/{session_id}` — List or revoke active sessions.
- `POST /api/auth/change-password` — Verify current password, update Argon2id hash, revoke other sessions.

## Workspace, RBAC & Audit Ledger (`/api/settings`)
Role hierarchy: `viewer (1) < analyst (2) < admin (3) < owner (4)`.
- `GET /api/settings` — Workspace metadata, integration configuration booleans (never raw secrets), and RBAC matrix.
- `PATCH /api/settings/workspace` (`admin+`) — Update workspace name or account type (`owner` only).
- `GET /api/settings/members` / `POST /api/settings/members` (`admin+`) / `PATCH /api/settings/members/{id}` (`owner`/`admin`) / `DELETE /api/settings/members/{id}` (`admin+`).
- `GET /api/settings/audit-logs` (`admin+`) — Paginated append-only audit ledger (`action`, `status`, `actor`, `resource_type`, `date_from`, `date_to`).
- `GET /api/settings/audit-logs/export?format=csv|json|pdf` (`admin+`) — Formula-safe CSV, JSON, or ReportLab PDF export (audit-logged).

## Dashboard Analytics, Activity Monitoring & Global Search
- `GET /api/dashboard/overview` — Live Security Posture Score (`0–100`), module counts, classification/severity breakdowns, activity trends (`days=1..90` or `date_from`/`date_to`), pipeline `event_distribution`, `engagement_metrics`, recent incidents/IOCs, and ML telemetry.
- `GET /api/dashboard/export?format=csv|pdf` — Audit-logged analytics & engagement report export in CSV or sanitized ReportLab PDF format.
- `GET /api/activity` — Unified server-paginated activity feed across URL, File, Email, Login, IOC, Incident, and (for admins) Audit events (`q`, `category`, `risk_level`, `date_from`, `date_to`, `sort_dir`).
- `GET /api/activity/export?format=csv|json|pdf` — Export filtered activity monitoring reports (audit-logged).
- `GET /api/activity/recent-records` / `POST /api/activity/recent-records` / `DELETE /api/activity/recent-records` — Persisted recently accessed investigation records per user and workspace.
- `GET /api/search` — Global workspace search across IOCs, incidents, URLs, files, emails, logins, and (for admins) audit logs (`q`, `limit_per_module`, `record_history`).
- `GET /api/search/history` / `DELETE /api/search/history/{entry_id}` / `DELETE /api/search/history` — Manage persisted operator search history.

## Threat Analysis Engines (`/api/analyze`)
Submissions require `analyst+`; history/detail reads allow `viewer+`.
- `POST /api/analyze/url` / `POST /api/analyze/url/batch` — Single or batch (max 20) SSRF-guarded URL inspection with RDAP, threat intel, and XGBoost ML.
- `GET /api/analyze/url/history` (`classification`, `q`, `sort_by`, `sort_dir`, pagination) & `GET /api/analyze/url/{analysis_id}`
- `POST /api/analyze/file` — Multipart zero-execution static file inspection.
- `GET /api/analyze/file/history` (`classification`, `q`, `sort_by`, `sort_dir`, pagination) & `GET /api/analyze/file/{analysis_id}`
- `POST /api/analyze/email` / `POST /api/analyze/email/eml` — Raw text and `.eml` RFC-5322 phishing analysis.
- `GET /api/analyze/email/history` (`classification`, `q`, `sort_by`, `sort_dir`, pagination) & `GET /api/analyze/email/{analysis_id}`
- `POST /api/analyze/login-logs` — Multipart CSV ingestion, Pandas feature pipeline, Isolation Forest scoring.
- `GET /api/analyze/login-logs/batches` / `GET /api/analyze/login-logs/batches/{batch_id}` / `GET /api/analyze/login-logs/events`

## Threat Intelligence, Incidents, Reports, Notifications & Assistant
- `GET/POST /api/threats`, `PATCH/DELETE /api/threats/{indicator_id}`, `POST /api/threats/import`, `GET /api/threats/lookup`, `GET /api/threats/export?format=csv|json` (supports `q`, `ioc_type`, `severity`, `source`, `confirmed_only`, `date_from`, `date_to`), `GET /api/threats/graph`, `POST /api/threats/correlate`.
- `GET/POST /api/incidents` (supports `status`, `severity`, `q`, `date_from`, `date_to`, `sort_by`, `sort_dir`, pagination), `GET/PATCH /api/incidents/{id}`, `POST/DELETE /api/incidents/{id}/iocs`.
- `GET /api/reports`, `GET /api/reports/workspace/pdf`, `GET /api/reports/{incident_id}/pdf`.
- `GET /api/notifications` (`unread_only`, `severity`, `category`), `GET /api/notifications/stream` (SSE live updates), `PATCH /api/notifications/{id}/read`, `POST /api/notifications/read-all`, `DELETE /api/notifications/read`, `DELETE /api/notifications/{id}`.
- `POST /api/assistant/chat` — Grounded AI Security Assistant (`workspace`, `url`, `file`, `email`, `login`, or `incident` context).
