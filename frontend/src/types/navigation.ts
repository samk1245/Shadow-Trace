export type NavSectionId =
  | "overview"
  | "url-analyzer"
  | "file-analyzer"
  | "email-intelligence"
  | "login-monitoring"
  | "threat-intelligence"
  | "ai-assistant"
  | "incident-reports"
  | "settings";

export interface NavSectionDefinition {
  id: NavSectionId;
  label: string;
  shortLabel: string;
  targetPhase: number;
  endpoint: string;
  description: string;
  securitySafeguards: string[];
  capabilities: string[];
}

export const NAV_SECTIONS: NavSectionDefinition[] = [
  {
    id: "overview",
    label: "Overview",
    shortLabel: "Overview",
    targetPhase: 1,
    endpoint: "/api/health & /api/dashboard/overview",
    description:
      "Live backend telemetry, authenticated workspace context, and platform readiness in Phase 2; security posture score and real database threat metrics activate in Phase 7.",
    securitySafeguards: [
      "Zero hardcoded telemetry metrics",
      "Real-time database & Redis health probing",
      "Strict request correlation IDs",
    ],
    capabilities: [
      "Live FastAPI liveness & readiness inspection",
      "Module implementation phase verification",
      "Security middleware verification",
    ],
  },
  {
    id: "url-analyzer",
    label: "URL Analyzer",
    shortLabel: "URLs",
    targetPhase: 3,
    endpoint: "POST /api/analyze/url",
    description:
      "Inspects lexical features, IP literals, redirect chains, HTTPS posture, URL shorteners, RDAP domain age, and ML phishing probabilities.",
    securitySafeguards: [
      "Blocks SSRF against RFC-1918, loopback, and metadata IPs",
      "Separates ML predictions from verified threat-intel hits",
      "Bounded HTTP redirect inspection",
    ],
    capabilities: [
      "Lexical & structural risk scoring (0–100)",
      "XGBoost / scikit-learn URL inference (Phase 6)",
      "Explainable risk indicators & remediation advice",
    ],
  },
  {
    id: "file-analyzer",
    label: "File Analyzer",
    shortLabel: "Files",
    targetPhase: 4,
    endpoint: "POST /api/analyze/file",
    description:
      "Performs strictly non-executing static inspection: file size bounds, magic-byte validation, SHA-256 hashing, metadata checks, and hash reputation lookups.",
    securitySafeguards: [
      "Zero file execution under all conditions",
      "Strict upload byte limits and MIME/extension mismatch detection",
      "Isolated non-executable buffer inspection",
    ],
    capabilities: [
      "SHA-256 fingerprint generation",
      "Static metadata & double-extension detection",
      "Malware hash intelligence lookup",
    ],
  },
  {
    id: "email-intelligence",
    label: "Email Intelligence",
    shortLabel: "Email",
    targetPhase: 4,
    endpoint: "POST /api/analyze/email",
    description:
      "Analyzes pasted messages or .eml uploads for sender spoofing, display-name mismatches, SPF/DKIM/DMARC failures, embedded links, and social engineering cues.",
    securitySafeguards: [
      "Safe static RFC-5322/EML parsing without rendering active scripts",
      "Strict attachment filename & link extraction",
      "Plain-English phishing risk breakdown",
    ],
    capabilities: [
      "Sender & Reply-To mismatch detection",
      "Urgency & fake payment cue scoring",
      "Embedded link cross-referencing",
    ],
  },
  {
    id: "login-monitoring",
    label: "Login Monitoring",
    shortLabel: "Logins",
    targetPhase: 5,
    endpoint: "POST /api/analyze/login-logs",
    description:
      "Ingests user-supplied authentication CSV logs and detects unusual login hours, brute-force bursts, unfamiliar IP patterns, and geo jumps via Isolation Forest.",
    securitySafeguards: [
      "Strict CSV schema & row-size validation",
      "Analyzes user-exported logs only (no third-party account access)",
      "Human-readable anomaly driver explanations",
    ],
    capabilities: [
      "Pandas temporal & burst feature pipeline",
      "Isolation Forest anomaly scoring (Phase 6)",
      "Brute-force & impossible-travel flagging",
    ],
  },
  {
    id: "threat-intelligence",
    label: "Threat Intelligence",
    shortLabel: "Intel",
    targetPhase: 7,
    endpoint: "GET /api/threats",
    description:
      "Centralized IOC repository with search, filters, date ranges, pagination, cross-module correlation, and Three.js threat relationship graphs.",
    securitySafeguards: [
      "Workspace-isolated IOC records",
      "Provenance tagging (ML vs Heuristic vs Confirmed Intel)",
      "Safe CSV/JSON indicator exports",
    ],
    capabilities: [
      "Unified URL, hash, sender, and IP correlation",
      "Interactive Recharts trend analytics",
      "IOC tagging & bulk export",
    ],
  },
  {
    id: "ai-assistant",
    label: "AI Security Assistant",
    shortLabel: "Assistant",
    targetPhase: 8,
    endpoint: "POST /api/assistant/chat",
    description:
      "Context-aware assistant answering questions about specific scan results and security best practices using a secure LLM backend plus deterministic rule-based fallback.",
    securitySafeguards: [
      "API keys stored strictly server-side",
      "Grounded in persisted workspace scan context",
      "Deterministic rule-based offline fallback",
    ],
    capabilities: [
      "Plain-English explanations of risk scores",
      "Actionable incident response guidance",
      "Graceful degradation when offline",
    ],
  },
  {
    id: "incident-reports",
    label: "Incident Reports",
    shortLabel: "Reports",
    targetPhase: 8,
    endpoint: "GET /api/reports",
    description:
      "Tracks correlated security incidents and generates downloadable ReportLab PDF reports summarizing findings, severity, evidence, and remediation steps.",
    securitySafeguards: [
      "RBAC-protected incident evidence access",
      "Sanitized PDF rendering (no HTML injection)",
      "Immutable audit trail for exports",
    ],
    capabilities: [
      "Incident triage status tracking",
      "Downloadable PDF investigation briefs",
      "Evidence & IOC lineage summary",
    ],
  },
  {
    id: "settings",
    label: "Settings",
    shortLabel: "Settings",
    targetPhase: 2,
    endpoint: "GET /api/auth/me & /api/settings",
    description:
      "Manages authentication sessions, multi-user workspace RBAC roles, external threat-intel key configuration status, and security audit logs.",
    securitySafeguards: [
      "Argon2id credential protection & JWT refresh rotation",
      "Never exposes raw API secrets to browser clients",
      "Append-only security audit log",
    ],
    capabilities: [
      "Individual & small-business workspace roles",
      "Active session revocation",
      "Audit event inspection",
    ],
  },
];
