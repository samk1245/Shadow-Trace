# ShadowTrace — 10-Phase Development Roadmap

| Phase | Scope | Key Deliverables | Status |
| :--- | :--- | :--- | :--- |
| **Phase 1** | Project Architecture & Setup | Folder structure, FastAPI core, config/logging/security headers, DB/Alembic scaffold, React+TS+Tailwind dark graphite shell, Docker Compose, Phase 1 tests | **Completed** |
| **Phase 2** | Authentication & Database | All 12 SQLAlchemy models, Alembic initial migration, Argon2id auth, JWT access+refresh rotation, RBAC (`owner`/`admin`/`analyst`/`viewer`), audit logging, auth UI | **Completed** |
| **Phase 3** | URL Threat Analyzer | Lexical/structural parser, SSRF-safe redirect inspection, RDAP domain age, external intel adapter, `POST /api/analyze/url`, URL Analyzer UI | **Completed** |
| **Phase 4** | File & Email Analysis | Safe static file quarantine/SHA-256/magic bytes/metadata inspector, EML/paste parser, SPF/DKIM/DMARC & phishing pattern engine, File & Email UIs | **Completed** |
| **Phase 5** | Login Anomaly Detection | CSV validation, Pandas feature pipeline (hour/burst/IP/geo delta/fail ratio), `POST /api/analyze/login-logs`, sample logs, Login Monitoring UI | **Completed** |
| **Phase 6** | Machine Learning Integration | URL classifier (`XGBoost` + `scikit-learn` eval: Precision/Recall/F1/Confusion Matrix), Login `IsolationForest`, model serialization & live inference | **Completed** |
| **Phase 7** | Threat Intelligence Dashboard | Live PostgreSQL Overview metrics, Security Posture Score, Threat Correlation Engine, IOC Management (search/filter/paginate/export), Recharts & Three.js topology | **Completed** |
| **Phase 8** | AI Assistant & Reporting | Grounded LLM assistant + deterministic rule fallback (`POST /api/assistant/chat`), ReportLab PDF incident reports (`GET /api/reports`, `GET /api/reports/{id}/pdf`), Notification Center | **Completed** |
| **Phase 9** | Security Hardening & Testing | Sliding-window rate limiter & 429 enforcement, upload/SSRF/CSV-formula abuse tests, RBAC & workspace isolation tests, full backend pytest + frontend Vitest suites | **Completed** |
| **Phase 10** | Deployment & Documentation | Non-root container & Docker Compose proxy configuration, environment hardening checklist, API reference, complete user & developer documentation | **Completed** |
