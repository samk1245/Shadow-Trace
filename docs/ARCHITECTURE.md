# ShadowTrace — System Architecture

## 1. Architectural Vision

ShadowTrace is a multi-layer, modular digital threat intelligence and security analysis platform designed for individuals and small businesses. It prioritizes **defensive, non-offensive static and behavioral analysis**, **explainable machine learning**, and **strict separation between heuristic/ML risk estimates and confirmed threat intelligence**.

```
+-----------------------------------------------------------------------------+
|                        CLIENT PRESENTATION LAYER                            |
|   React + TypeScript + Tailwind CSS + Framer Motion + Recharts + Three.js   |
|  - 9 Domain Workspaces (Overview, URL, File, Email, Login, Intel, AI, PDF)  |
|  - Dark Graphite Surface System + Emerald / Electric Blue Telemetry Accents |
+--------------------------------------+--------------------------------------+
                                       | HTTPS / REST JSON (JWT + CSRF/CORS)
                                       v
+-----------------------------------------------------------------------------+
|                      API GATEWAY & SECURITY MIDDLEWARE                      |
|                         FastAPI + Pydantic v2 + Uvicorn                     |
|  - Security Headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options)    |
|  - Sliding-Window Rate Limiter (Redis primary, in-memory fallback)          |
|  - Request ID Correlation & Structured Audit Logging                        |
|  - Argon2id Password Hashing + JWT Access/Refresh Session Verification      |
+--------------------------------------+--------------------------------------+
                                       |
         +-----------------------------+-----------------------------+
         v                             v                             v
+------------------+        +--------------------+        +-------------------+
|  ANALYSIS CORE   |        |   ML INFERENCE     |        | INTELLIGENCE & AI |
|  - URL Inspector |        |  - URL XGBoost /   |        | - Correlation     |
|  - Static File   |        |    GradientBoost   |        |   Engine          |
|    Hash & Meta   |        |  - Login Isolation |        | - Posture Scorer  |
|  - Email Parser  |        |    Forest Anomaly  |        | - LLM Assistant   |
|  - Login CSV     |        |  - Feature SHAP-   |        |   + Rule Fallback |
|    Validator     |        |    style Drivers   |        | - PDF Reporter    |
+--------+---------+        +---------+----------+        +---------+---------+
         |                            |                             |
         +----------------------------+-----------------------------+
                                      |
         +----------------------------+-----------------------------+
         v                                                          v
+----------------------------------+             +----------------------------+
|         PRIMARY STORAGE          |             |   OPTIONAL CACHE / QUEUE   |
|    PostgreSQL 16 (SQLAlchemy)    |             |          Redis 7           |
|  - Alembic Versioned Migrations  |             |  - Intel Response Cache    |
|  - Multi-Tenant Workspace RBAC   |             |  - Rate-Limit Counters     |
|  - Audit Trails & IOC Graph      |             |  - Async Job Dispatch      |
+----------------------------------+             +----------------------------+
```

## 2. Core Architectural Principles

1. **Zero-Execution Safety Guarantee**:
   - Uploaded files are streamed directly into isolated memory/temporary buffers for SHA-256 hashing, magic-byte inspection, and static metadata parsing, then immediately purged or quarantined without execute permissions.
   - URL inspection applies SSRF protections (blocking RFC-1918, loopback, link-local, and cloud-metadata IPs) before making constrained metadata requests.
2. **Explainability & Grounding**:
   - Every ML prediction is returned alongside its feature-level contributing signals (`ml_prediction`) and explicitly separated from confirmed threat-intel matches (`intel_verification`).
3. **Graceful External Degradation**:
   - Threat intelligence APIs (e.g., VirusTotal, URLhaus), WHOIS/RDAP lookups, Redis caching, and external LLM providers are isolated behind adapter interfaces with strict timeouts and deterministic local fallbacks.
4. **Workspace Isolation & RBAC**:
   - All telemetry, IOCs, incidents, and audit records are scoped to a `workspace_id` with role enforcement (`owner`, `admin`, `analyst`, `viewer`).

## 3. API Routing Strategy

All REST endpoints are mounted under `/api` (matching the platform API contract):
- `GET /api/health` & `GET /api/ready` — Liveness, database/Redis readiness, and module build status (Phase 1).
- `POST /api/auth/*` — Registration, login, refresh rotation, logout, session revocation (Phase 2).
- `POST /api/analyze/url` — URL feature extraction, ML inference, threat intel check (Phase 3 & 6).
- `POST /api/analyze/file` — Static file inspection, SHA-256 hash lookup (Phase 4).
- `POST /api/analyze/email` — Header/SPF/DKIM/DMARC & phishing intent analysis (Phase 4).
- `POST /api/analyze/login-logs` — CSV ingestion & Isolation Forest anomaly detection (Phase 5 & 6).
- `GET /api/dashboard/overview` & `/api/threats` & `/api/incidents` — Telemetry & IOC management (Phase 7).
- `POST /api/assistant/chat` & `GET/POST /api/reports` — Grounded AI assistant & PDF generation (Phase 8).
