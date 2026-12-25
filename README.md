# ShadowTrace

**Personal Digital Threat Intelligence & Security Analysis Platform**

ShadowTrace helps individuals and small businesses safely investigate suspicious URLs, static files, emails, and authentication logs using explainable machine learning, cross-module threat correlation, and structured PDF incident reporting.

---

## Platform Status (All 10 Phases Complete)

- **Phases 1–2 (Core Architecture, Database & Auth):** FastAPI + Pydantic v2 gateway, security headers, sliding-window rate limiting, all 12 PostgreSQL/SQLAlchemy 2.x tables + Alembic migrations, Argon2id credential hashing, JWT access/refresh rotation with replay detection, workspace RBAC (`owner`/`admin`/`analyst`/`viewer`), and append-only audit logging.
- **Phase 3 (URL Threat Analyzer):** Lexical/structural parser, batch URL scanning (up to 20 URLs), SSRF guard blocking private/loopback/metadata/obfuscated IPs across redirect hops, RDAP domain-age lookup, and VirusTotal/URLhaus adapters with Redis/memory caching.
- **Phase 4 (Static File & Email Phishing Analysis):** Zero-execution static file inspection (magic bytes, double-extension/bidi spoofing, Shannon entropy, ZIP/OOXML macro & script scanning, SHA-256 hash intel) and RFC-5322/`.eml` email parser (SPF/DKIM/DMARC, Reply-To spoofing, deceptive HTML anchor links, BEC/urgency scoring, one-click URL Lab pivot).
- **Phases 5–6 (Login Anomaly Detection & Live ML Integration):** Pandas CSV validation, workspace event explorer, and temporal/burst/geo-jump feature engineering paired with trained **XGBoost** URL classification (`ml/url/train.py`) and **Isolation Forest** login anomaly scoring (`ml/login/train.py`), serialized into `ml/artifacts/` and `backend/ml_artifacts/`.
- **Phases 7–8 (Threat Intel Dashboard, AI Assistant & PDF Reports):** Live Security Posture Score, automatic & background-worker cross-module Threat Correlation Engine, IOC CRUD + auto-classified bulk import + cross-module pivot lookup + formula-safe CSV/JSON export, Recharts trends & interactive 3D/2D topology graph, grounded AI Security Assistant (`workspace`, `url`, `file`, `email`, `login`, and `incident` contexts via server-side LLM + deterministic offline fallback), Notification Center, incident IOC linking, and ReportLab PDF incident & executive workspace posture briefs.
- **Phases 9–10 (Hardening, Verification & Deployment):** Comprehensive pytest & Vitest integration suites covering SSRF, upload limits, rate limiting, CSV neutralization, RBAC, and tenant isolation; non-root backend Docker container and complete API/security documentation.
- **Refinement Pass (Theme System, Profile Management & Resilience):** Persistent dark/light theme switcher (`ThemeProvider` + `ThemeToggle` across Topbar, AuthScreen, and Settings), restrained matte surface system, `ErrorBoundary` recovery wrappers on every lazy-loaded workspace, reusable `ConfirmDialog`, mobile drawer workspace switcher, and audit-logged operator profile editing (`PATCH /api/auth/me`).
- **Analytics, Live Telemetry & Triage Upgrade:** Configurable `7D` / `14D` / `30D` activity trend windows (`GET /api/dashboard/overview?days=...`), 30-second live telemetry sync and 20-second background notification polling with severity filtering and dismissal (`DELETE /api/notifications/{id}`), classification verdict distribution & quick-triage launchpad, semantic severity/confidence sorting & source filtering on IOCs (`GET /api/threats`), incident text search & risk sorting (`GET /api/incidents`), search/sorting across URL/File/Email scan histories (`q`, `sort_by`, `sort_dir`), SQL-aggregated dashboard telemetry, in-flight GET request deduplication, Command Palette recent threat pivot history, and formula-safe CSV/JSON exports on the Investigation Timeline, Incident Reports, and Security Audit Ledger (`GET /api/settings/audit-logs/export`).

## System Architecture

```mermaid
flowchart LR
  UI["React 18 + Vite + Tailwind v4<br/>(Recharts, Three.js, Framer Motion)"] -->|"REST + JWT + X-Workspace-ID<br/>(GET Deduplication)"| API["FastAPI Gateway<br/>(RBAC, Rate Limiting, Security Headers)"]
  API -->|"Async SQLAlchemy 2.x"| DB[("PostgreSQL / SQLite")]
  API -->|"Caching & Rate Limits"| Cache[("Redis / In-Memory")]
  API -->|"Inference"| ML["XGBoost (URL) &<br/>Isolation Forest (Login)"]
  API -->|"Safe Inspection"| Net["SSRF-Guarded Inspector<br/>& RDAP / Threat Intel"]
  API -->|"Exports"| PDF["ReportLab PDF &<br/>Formula-Safe CSV/JSON"]
```

## Project Structure

- `backend/` — FastAPI application, SQLAlchemy 2.x models, Alembic migrations, ML inference, SSRF-safe analyzers, correlation engine, ReportLab PDF generator, and `pytest` suite.
- `frontend/` — React 18 + TypeScript + Vite SPA with lazy-loaded workspaces, Recharts analytics, Three.js threat topology graph, dark/light theme system, Evidence Vault, and `vitest` suite.
- `ml/` — Training pipelines (`ml/url/train.py`, `ml/login/train.py`) and serialized model artifacts.
- `datasets/` — Benchmark URLs, sample `.eml` messages, and login CSVs for testing and training.
- `docs/` — Architecture, database schema, API reference, roadmap, and security hardening guides.

## Key Environment Variables

| Variable | Description | Default / Requirement |
| :--- | :--- | :--- |
| `APP_ENV` | Runtime environment (`development`, `test`, `staging`, `production`) | `development` |
| `DATABASE_URL` | Async SQLAlchemy connection string | `sqlite+aiosqlite:///./shadowtrace_dev.db` |
| `JWT_SECRET_KEY` | Cryptographic secret (>=32 chars required in staging/prod) | Dev placeholder |
| `REDIS_URL` | Optional Redis URL for caching & distributed rate limits | `None` (in-memory fallback) |
| `VIRUSTOTAL_API_KEY` | Optional VirusTotal v3 API key for enrichment | `None` |
| `URLHAUS_AUTH_KEY` | Optional URLhaus API key for threat lookups | `None` |
| `LLM_API_KEY` | Optional OpenAI-compatible key for AI Security Assistant | `None` (deterministic fallback) |

## Architecture & Documentation

- [System Architecture](docs/ARCHITECTURE.md)
- [Database Schema](docs/DATABASE_SCHEMA.md)
- [10-Phase Development Roadmap](docs/ROADMAP.md)
- [REST API Reference](docs/API_REFERENCE.md)
- [Security & Production Hardening Checklist](docs/SECURITY_HARDENING.md)

## Quick Start (Local Development)

### 1. Environment Configuration
Copy `.env.example` to `.env` and set a cryptographic `JWT_SECRET_KEY` (required outside `development`/`test` mode).

### 2. Backend Setup (Python 3.12+)
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate | macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

Retrain ML classifiers (optional; pre-trained models ship in `backend/ml_artifacts/` and `ml/artifacts/`):
```bash
backend/.venv/Scripts/python.exe ml/url/train.py
backend/.venv/Scripts/python.exe ml/login/train.py
```

Run backend test suite:
```bash
cd backend
pytest
```

### 3. Frontend Setup (Node.js 20+)
```bash
cd frontend
npm install
npm run dev
```

Run frontend typecheck, tests, and production build:
```bash
cd frontend
npm run typecheck
npm test -- --run
npm run build
```

### 4. Full Stack with PostgreSQL & Redis (Docker Compose)
```bash
docker compose up --build
```
- Backend API: `http://localhost:8000` (`/api/health`, `/api/ready`, `/docs` in non-production)
- Frontend UI: `http://localhost:5173`
