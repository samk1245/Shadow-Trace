# ShadowTrace

**Personal Digital Threat Intelligence & Security Analysis Platform**

ShadowTrace helps individuals and small businesses safely investigate suspicious URLs, static files, emails, and authentication logs using explainable machine learning, threat intelligence correlation, and structured incident reporting.

---

## Current Build Status

- **Phase 1 (Project Architecture & Setup):** Implemented & Verified (Architecture specs, DB schema design, FastAPI core + health/readiness/security middleware, Alembic scaffold, React + TypeScript + Tailwind dark-graphite frontend shell, Docker Compose).
- **Phases 2–10:** Scheduled per [docs/ROADMAP.md](docs/ROADMAP.md) (not yet active).

## Architecture & Documentation

- [System Architecture](docs/ARCHITECTURE.md)
- [Database Schema](docs/DATABASE_SCHEMA.md)
- [10-Phase Development Roadmap](docs/ROADMAP.md)

## Quick Start (Local Development)

### 1. Environment Configuration
Copy `.env.example` to `.env` and set a strong `JWT_SECRET_KEY` (required outside `development` mode).

### 2. Backend Setup (Python 3.12+)
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate | macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Run backend tests:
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

Run frontend checks & tests:
```bash
cd frontend
npm run typecheck
npm test
npm run build
```

### 4. Full Stack with PostgreSQL & Redis (Docker Compose)
```bash
docker compose up --build
```
