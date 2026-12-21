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
- **Analytics, Live Telemetry & Triage Upgrade:** Configurable `7D` / `14D` / `30D` activity trend windows (`GET /api/dashboard/overview?days=...`), 30-second live telemetry sync and 20-second background notification polling with severity filtering, classification verdict distribution & quick-triage launchpad, semantic severity/confidence sorting & source filtering on IOCs (`GET /api/threats`), incident text search & risk sorting (`GET /api/incidents`), and formula-safe CSV/JSON exports on the Investigation Timeline and Incident Reports workspaces.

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
