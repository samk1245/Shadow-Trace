# ShadowTrace

**Threat Intelligence, Security Analysis & Activity Monitoring Platform**

ShadowTrace is a full-stack defensive security operations and threat intelligence platform built for individuals and small security teams. It enables safe, zero-execution investigation of suspicious URLs, files, RFC-5322 emails, and authentication logs—backed by explainable machine learning, cross-module IOC correlation, unified activity monitoring, real-time notifications, customizable analytics, and sanitized CSV/PDF reporting.

---

## Core Features

### Threat Analysis & Explainable ML
- **Intelligent URL Threat Analyzer (`/api/analyze/url`, `/api/analyze/url/batch`):** Lexical feature extraction, batch scanning (up to 20 deduplicated URLs), SSRF guard blocking private/loopback/metadata/obfuscated IPs across redirect hops, RDAP domain-age lookup, external VirusTotal/URLhaus adapters, and trained **XGBoost** classification (`ml/url/train.py`).
- **Zero-Execution Static File Analyzer (`/api/analyze/file`):** Magic-byte vs extension validation, double-extension and Unicode bidi-override detection, SHA-256/MD5 hashing, Shannon entropy profiling, ZIP/OOXML macro & script inspection, and hash threat intelligence.
- **Email Phishing Intelligence (`/api/analyze/email`, `/api/analyze/email/eml`):** Raw text and `.eml` RFC-5322 parsing, SPF/DKIM/DMARC evaluation, From/Reply-To/Return-Path spoofing checks, deceptive HTML anchor extraction, BEC urgency scoring, and one-click URL Lab pivoting.
- **Login Anomaly Detection (`/api/analyze/login-logs`):** Pandas CSV validation, sliding-window burst/velocity/geo-jump feature engineering, and **Isolation Forest** anomaly scoring (`ml/login/train.py`) with formula-safe CSV exports.

### Intelligence, Correlation & Reporting
- **Customizable Analytics Dashboard (`/api/dashboard/overview`, `/api/dashboard/export`):** Live Security Posture Score (`0–100`), configurable `7D` / `14D` / `30D` / `90D` and custom date-range windows, Recharts activity trends, pipeline event distribution, operator engagement metrics (velocity delta, active operators, top contributors, average risk, incident resolution rate), customizable drag/toggle widget layout persisted per user, and one-click **CSV & ReportLab PDF** analytics report exports.
- **Unified Activity Monitoring & Event Tracking (`/api/activity`, `/api/activity/export`):** Single server-side chronological feed across URL scans, file scans, email scans, login batches, threat indicators, security incidents, and admin audit events—with search, category/risk/date filters, sorting, server pagination, and **CSV/JSON/PDF** exports.
- **Global Search, Search History & Recently Accessed Records (`/api/search`, `/api/activity/recent-records`):** `Cmd/Ctrl+K` Command Palette running live debounced search across all workspace modules (plus audit logs for admins), database-persisted search history, recently accessed records with direct deep-linking, and cross-module IOC pivoting.
- **Threat Intelligence & IOC Center (`/api/threats`):** Full IOC CRUD, auto-classified bulk feed import, semantic severity/confidence sorting, source and date-range filtering, cross-module pivot lookup, formula-safe CSV/JSON export, automated Threat Correlation Engine, and interactive Three.js 3D / SVG 2D relationship topology.
- **Real-Time Notification Center (`/api/notifications`, `/api/notifications/stream`):** Authenticated Server-Sent Events (SSE) push stream with automatic polling fallback, live high/critical alert toast notifications, severity filtering, deep-linking straight to correlated incidents, mark-read/clear-read controls, and dismissal.
- **Incident Reports & Sanitized PDF Briefs (`/api/incidents`, `/api/reports`):** Full incident triage lifecycle (`open`, `investigating`, `mitigated`, `closed`), IOC linking/unlinking, remediation checklists, paginated/date-filtered queue, CSV export, and sanitized **ReportLab PDF** incident & executive workspace posture reports.
- **Grounded AI Security Assistant (`/api/assistant/chat`):** Context-grounded explanations across workspace, URL, file, email, login batch, and incident records using an optional server-side LLM with deterministic local fallback.

### Security, Governance & Observability
- **Authentication & Session Security (`/api/auth`):** Argon2id password hashing, short-lived JWT access tokens + rotating single-use refresh tokens with replay detection, per-device session listing/revocation, and password rotation.
- **User Profile & Personalized Preferences (`/api/auth/me`, `/api/auth/preferences`):** Persisted display name, job title, timezone, dark/light theme, default analytics window, live telemetry toggle, minimum notification severity, compact tables toggle, and customizable dashboard widget order.
- **4-Tier Workspace RBAC & Audit Ledger (`/api/settings`):** Strict workspace tenant isolation across `owner`, `admin`, `analyst`, and `viewer` roles, confirmation dialogs for destructive actions, and an append-only audit ledger with action/actor/resource/status/date-range filters, expandable JSON detail inspection, and **CSV/JSON/PDF** export.
- **System Health & Runtime Error Telemetry (`/api/health`, `/api/ready`, `/api/system/health-metrics`):** Live database latency probing, uptime tracking, request volume, 2xx/4xx/5xx status breakdown, p50/p95 API latency, ML model & background worker status, and RBAC-gated sanitized API error diagnostics.

---

## Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend API** | Python 3.12+, FastAPI, Pydantic v2, Uvicorn, Structlog |
| **Database & Migrations** | SQLAlchemy 2.x (Async), Alembic, PostgreSQL 16 (production), SQLite + aiosqlite (local dev/test) |
| **Security & Auth** | Argon2id (`argon2-cffi`), PyJWT, sliding-window rate limiting (`limits`), SSRF IP/DNS validator, HTTP security headers |
| **Machine Learning** | XGBoost (URL classifier), scikit-learn Isolation Forest (login anomaly detector), Pandas, NumPy, Joblib |
| **Caching & Reports** | Redis (optional with automatic in-memory fallback), ReportLab (sanitized PDF generation) |
| **Frontend SPA** | React 18, TypeScript 5.7, Vite 6, Tailwind CSS v4, Framer Motion, Recharts, Three.js, Lucide Icons |
| **Testing** | Pytest + pytest-asyncio + FastAPI TestClient (backend), Vitest + Testing Library + jsdom (frontend) |

---

## System Architecture

```mermaid
flowchart LR
  UI["React 18 + Vite + Tailwind v4<br/>(Global Search, Customizable Widgets,<br/>Recharts, Three.js, SSE Notifications)"] -->|"REST + SSE + JWT + X-Workspace-ID<br/>(In-Flight GET Deduplication)"| API["FastAPI Gateway<br/>(RBAC, Rate Limiting, Security Headers,<br/>Runtime Latency & Error Telemetry)"]
  API -->|"Async SQLAlchemy 2.x<br/>(Composite Workspace Indexes)"| DB[("PostgreSQL / SQLite<br/>16 Versioned Tables")]
  API -->|"Caching & Rate Limits"| Cache[("Redis / In-Memory")]
  API -->|"Inference"| ML["XGBoost (URL) &<br/>Isolation Forest (Login)"]
  API -->|"Safe Inspection"| Net["SSRF-Guarded Inspector<br/>& RDAP / Threat Intel"]
  API -->|"Sanitized Exports"| PDF["ReportLab PDF &<br/>Formula-Safe CSV/JSON"]
```

### Project Structure

```text
shadow trace/
├── backend/
│   ├── alembic/versions/     # Versioned schema migrations (16 tables + composite indexes)
│   ├── app/
│   │   ├── api/routes/       # auth, dashboard, activity, search, analyze, threats, incidents, notifications, settings, health, assistant
│   │   ├── core/             # config, auth, rbac, security, rate_limit, telemetry, logging, exceptions
│   │   ├── models/           # SQLAlchemy 2.x ORM models (auth, analyses, intelligence, governance)
│   │   ├── schemas/          # Pydantic v2 request/response contracts
│   │   ├── services/         # analyzers, ML inference, correlation, RDAP, threat intel, PDF reporter, audit
│   │   └── workers/          # Background workspace correlation sweep worker
│   ├── ml_artifacts/         # Serialized XGBoost & Isolation Forest models + metrics
│   └── tests/                # Pytest integration, security, migration, and feature test suites
├── frontend/
│   ├── src/
│   │   ├── components/       # AppShell, Sidebar, Topbar (Global Search + SSE Notifs), EvidenceVault, InvestigationTimeline, UI primitives
│   │   ├── features/         # Overview, URL/File/Email/Login Analyzers, Threat Intel, AI Assistant, Incidents, Settings, Auth
│   │   ├── lib/              # API client (JWT refresh, GET dedupe, SSE stream), CSV utils, theme, investigation store
│   │   └── types/            # Shared TypeScript interfaces
│   └── tests/                # Vitest component & full-platform integration suites
├── ml/                       # Reproducible ML training pipelines (ml/url/train.py, ml/login/train.py)
├── datasets/                 # Sample URLs, .eml phishing messages, and login anomaly CSVs
└── docs/                     # Architecture, DB schema, API reference, roadmap, security hardening
```

---

## Installation & Quick Start

### Prerequisites
- **Python 3.12+**
- **Node.js 20+** and `npm`
- Optional: **Docker & Docker Compose** for full PostgreSQL + Redis deployment

### 1. Configure Environment
```bash
cp .env.example .env
```
Generate a strong `JWT_SECRET_KEY` (required outside `development`/`test` mode):
```bash
python -c "import secrets; print(secrets.token_urlsafe(64))"
```

### 2. Backend Setup
```bash
cd backend
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS / Linux:      source .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

Retrain ML classifiers (optional; pre-trained models ship in `backend/ml_artifacts/` and `ml/artifacts/`):
```bash
python ml/url/train.py
python ml/login/train.py
```

### 3. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`. Vite proxies `/api` requests to `http://localhost:8000`.

### 4. Docker Compose (PostgreSQL + Redis + Backend + Frontend)
```bash
docker compose up --build
```
- Backend API: `http://localhost:8000` (`/api/health`, `/api/ready`, `/docs` in non-production)
- Frontend UI: `http://localhost:5173`

---

## Environment Configuration

| Variable | Description | Default / Requirement |
| :--- | :--- | :--- |
| `APP_ENV` | Runtime mode (`development`, `test`, `staging`, `production`) | `development` |
| `DATABASE_URL` | Async SQLAlchemy connection string | `sqlite+aiosqlite:///./shadowtrace_dev.db` |
| `JWT_SECRET_KEY` | Cryptographic JWT signing key (`>= 32` chars required in staging/prod) | Dev placeholder |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Access JWT lifetime in minutes | `15` |
| `REFRESH_TOKEN_EXPIRE_DAYS` | Refresh token lifetime in days | `7` |
| `CORS_ORIGINS` | Allowed frontend origins (no wildcards in production) | `["http://localhost:5173","http://127.0.0.1:5173"]` |
| `RATE_LIMIT_DEFAULT` | Sliding-window API rate limit | `120/minute` |
| `MAX_UPLOAD_SIZE_BYTES` | Maximum static file/CSV/EML upload size | `10485760` (10 MB) |
| `REDIS_URL` | Optional Redis URL for caching & distributed rate limits | `None` (in-memory fallback) |
| `VIRUSTOTAL_API_KEY` | Optional VirusTotal v3 API key (server-side only) | `None` |
| `URLHAUS_AUTH_KEY` | Optional URLhaus API key (server-side only) | `None` |
| `LLM_API_BASE_URL` / `LLM_API_KEY` | Optional OpenAI-compatible endpoint & key for AI Assistant | `None` (deterministic fallback) |
| `ENABLE_BACKGROUND_WORKERS` | Enable periodic background correlation sweeps | `false` |
| `VITE_API_BASE_URL` | Frontend API base path | `/api` |

---

## API Documentation

Full endpoint documentation lives in [docs/API_REFERENCE.md](docs/API_REFERENCE.md), and interactive OpenAPI docs are available at `/docs` in non-production environments.

| Domain | Key Endpoints |
| :--- | :--- |
| **System & Observability** | `GET /api/health`, `GET /api/ready`, `GET /api/system/architecture`, `GET /api/system/ml-models`, `GET /api/system/workers`, `GET /api/system/health-metrics` |
| **Auth, Profile & Preferences** | `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/refresh`, `POST /api/auth/logout`, `GET /api/auth/me`, `PATCH /api/auth/me`, `GET /api/auth/preferences`, `PATCH /api/auth/preferences`, `GET /api/auth/sessions`, `DELETE /api/auth/sessions/{id}`, `POST /api/auth/change-password` |
| **Dashboard & Analytics** | `GET /api/dashboard/overview?days=7\|14\|30\|90&date_from=&date_to=`, `GET /api/dashboard/export?format=csv\|pdf` |
| **Activity & Recent Records** | `GET /api/activity`, `GET /api/activity/export?format=csv\|json\|pdf`, `GET/POST/DELETE /api/activity/recent-records` |
| **Global Search & History** | `GET /api/search?q=&record_history=true`, `GET/DELETE /api/search/history`, `DELETE /api/search/history/{id}` |
| **Threat Analyzers** | `POST /api/analyze/url`, `POST /api/analyze/url/batch`, `GET /api/analyze/url/history`, `POST /api/analyze/file`, `GET /api/analyze/file/history`, `POST /api/analyze/email`, `POST /api/analyze/email/eml`, `GET /api/analyze/email/history`, `POST /api/analyze/login-logs`, `GET /api/analyze/login-logs/batches`, `GET /api/analyze/login-logs/events` |
| **IOCs & Correlation** | `GET/POST /api/threats`, `PATCH/DELETE /api/threats/{id}`, `POST /api/threats/import`, `GET /api/threats/lookup`, `GET /api/threats/export?format=csv\|json`, `GET /api/threats/graph`, `POST /api/threats/correlate` |
| **Incidents & PDF Reports** | `GET/POST /api/incidents`, `GET/PATCH /api/incidents/{id}`, `POST/DELETE /api/incidents/{id}/iocs`, `GET /api/reports/workspace/pdf`, `GET /api/reports/{id}/pdf` |
| **Notifications & Assistant** | `GET /api/notifications`, `GET /api/notifications/stream` (SSE), `PATCH /api/notifications/{id}/read`, `POST /api/notifications/read-all`, `DELETE /api/notifications/read`, `DELETE /api/notifications/{id}`, `POST /api/assistant/chat` |
| **Settings, RBAC & Audit** | `GET /api/settings`, `PATCH /api/settings/workspace`, `GET/POST/PATCH/DELETE /api/settings/members`, `GET /api/settings/audit-logs`, `GET /api/settings/audit-logs/export?format=csv\|json\|pdf` |

---

## Screenshots

| View | Description |
| :--- | :--- |
| **Executive Overview & Customizable Analytics** | Live Security Posture radial gauge, customizable/reorderable telemetry widgets, `7D`/`14D`/`30D`/`90D` + custom date-range activity trends, pipeline event distribution, operator engagement metrics, and CSV/PDF export actions. |
| **Unified Investigation Timeline & Activity Monitor** | Single server-paginated feed across URL/File/Email/Login scans, IOC sightings, incidents, and admin audit events with search, risk/date filters, Evidence Vault bookmarking, and CSV/PDF report exports. |
| **Global Search & Command Palette (`Cmd/Ctrl+K`)** | Debounced workspace-wide record search across all analyzers, IOCs, incidents, and audit events, paired with persisted search history and recently accessed records. |
| **Threat Intelligence & 3D/2D Relationship Graph** | Filterable, sortable IOC registry with bulk auto-classified import, cross-module pivot lookup, confirmation-guarded deletion, and interactive Three.js/SVG topology visualization. |
| **System Health, RBAC & Audit Ledger** | Real-time API latency (`p50`/`p95`), DB probe latency, status breakdown, RBAC-gated API error diagnostics, team role management, session revocation, and filterable CSV/JSON/PDF audit exports. |

*(Add captured PNGs under `docs/screenshots/` to embed project visuals directly in this table.)*

---

## Testing & Quality Assurance

### Backend Suite (Pytest + Alembic Migration Verification)
```bash
cd backend
pytest -v
```
Covers authentication & JWT replay detection, RBAC & tenant isolation, SSRF protection, upload limits, CSV formula neutralization, ML classifiers, Alembic upgrade/downgrade cycles across all 16 tables, unified activity monitoring, global search, user preferences, analytics exports, system health telemetry, and SSE notification streaming.

### Frontend Suite (TypeScript + Vitest + Production Build)
```bash
cd frontend
npm run typecheck
npm test
npm run build
```

---

## Additional Documentation

- [System Architecture](docs/ARCHITECTURE.md)
- [Database Schema](docs/DATABASE_SCHEMA.md)
- [REST API Reference](docs/API_REFERENCE.md)
- [Development Roadmap](docs/ROADMAP.md)
- [Security & Production Hardening Checklist](docs/SECURITY_HARDENING.md)

---

## Future Development Roadmap

- **Webhook & SIEM Forwarding:** Push critical correlated incidents and audit events to Slack, Microsoft Teams, or syslog/CEF sinks with HMAC request signing.
- **Scheduled Report Delivery:** Automated weekly executive PDF posture briefs and anomaly summaries delivered via configurable SMTP or webhook channels.
- **TOTP MFA & SSO (OIDC/SAML):** Optional multi-factor authentication and enterprise IdP integration for business workspaces.
- **STIX/TAXII Feed Sync:** Bidirectional threat intelligence exchange with open and commercial STIX 2.1 collections.
- **Custom Detection Rules & Alert Policies:** Workspace-configurable risk thresholds and automated incident escalation policies.
