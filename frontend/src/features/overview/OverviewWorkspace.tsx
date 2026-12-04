import { ArrowRight, CheckCircle2, Database, Layers, Lock, Server } from "lucide-react";
import type { NavSectionId } from "../../types/navigation";
import type {
  ArchitectureStatusResponse,
  HealthResponse,
  ReadinessResponse,
} from "../../types/system";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";
import { StatusBanner } from "../../components/ui/StatusBanner";

interface OverviewWorkspaceProps {
  health: HealthResponse | null;
  readiness: ReadinessResponse | null;
  architecture: ArchitectureStatusResponse | null;
  isLoading: boolean;
  error: string | null;
  onRetry: () => void;
  onNavigateModule: (sectionId: NavSectionId) => void;
}

export function OverviewWorkspace({
  health,
  readiness,
  architecture,
  isLoading,
  error,
  onRetry,
  onNavigateModule,
}: OverviewWorkspaceProps) {
  const validNavIds = new Set<string>([
    "overview",
    "url-analyzer",
    "file-analyzer",
    "email-intelligence",
    "login-monitoring",
    "threat-intelligence",
    "ai-assistant",
    "incident-reports",
    "settings",
  ]);

  return (
    <div className="space-y-6">
      {isLoading && !health ? (
        <StatusBanner
          variant="loading"
          title="Connecting to ShadowTrace Backend"
          description="Probing /api/health, /api/ready, and /api/system/architecture..."
        />
      ) : null}

      {error ? (
        <StatusBanner
          variant="error"
          title="Backend Connection Unavailable"
          description={error}
          actionLabel="Retry Connection"
          onAction={onRetry}
        />
      ) : null}

      {/* Hero Posture & Phase 1 Verification Panel */}
      <Card elevated className="relative overflow-hidden border-slate-800/90">
        <div className="flex flex-col gap-5 md:flex-row md:items-center md:justify-between">
          <div className="max-w-2xl space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="emerald">Phase 1 · Architecture & Setup</Badge>
              <Badge tone="blue">{health ? `v${health.version}` : "Awaiting API"}</Badge>
            </div>
            <h2 className="font-[var(--font-display)] text-2xl font-semibold tracking-tight text-slate-50">
              Platform Foundation & Runtime Telemetry
            </h2>
            <p className="text-sm leading-relaxed text-slate-400">
              ShadowTrace separates live infrastructure diagnostics from unimplemented security
              modules. Threat metrics and posture scores populate in Phase 7 once database tables
              and ML analysis pipelines are active.
            </p>
          </div>

          <div className="flex shrink-0 flex-col items-start gap-2 rounded-xl border border-slate-800 bg-[#06070a] px-4 py-3 md:items-end">
            <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
              Environment
            </span>
            <span className="font-mono text-sm font-medium text-emerald-300">
              {health ? `${health.environment} (${health.status})` : "Disconnected"}
            </span>
            <span className="font-mono text-[11px] text-slate-500">
              {health ? new Date(health.timestamp).toLocaleTimeString() : "No live heartbeat"}
            </span>
          </div>
        </div>
      </Card>

      {/* Real Infrastructure Probes */}
      <div className="grid gap-4 sm:grid-cols-3">
        <Card>
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">API Gateway</span>
            <Server className="h-4 w-4 text-emerald-400" />
          </div>
          <p className="mt-3 font-[var(--font-display)] text-xl font-semibold text-slate-100">
            {health ? "Operational" : error ? "Offline" : "Probing..."}
          </p>
          <p className="mt-1 font-mono text-xs text-slate-400">
            {health ? health.phase : "FastAPI + Uvicorn"}
          </p>
        </Card>

        <Card>
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Database Probe</span>
            <Database className="h-4 w-4 text-sky-400" />
          </div>
          <p className="mt-3 font-[var(--font-display)] text-xl font-semibold text-slate-100">
            {readiness?.database.status === "healthy"
              ? "Healthy"
              : readiness?.database.status === "unhealthy"
                ? "Degraded"
                : "Pending"}
          </p>
          <p className="mt-1 font-mono text-xs text-slate-400">
            {readiness?.database.driver ?? "SQLAlchemy Async"}
          </p>
        </Card>

        <Card>
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-400">Redis Cache / Queue</span>
            <Layers className="h-4 w-4 text-slate-400" />
          </div>
          <p className="mt-3 font-[var(--font-display)] text-xl font-semibold text-slate-100">
            {readiness?.redis.status === "healthy"
              ? "Connected"
              : readiness?.redis.status === "not_configured"
                ? "Fallback Mode"
                : readiness?.redis.status === "unhealthy"
                  ? "Unreachable"
                  : "Pending"}
          </p>
          <p className="mt-1 truncate font-mono text-xs text-slate-400">
            {readiness?.redis.detail ?? "In-memory rate limiter ready"}
          </p>
        </Card>
      </div>

      {/* Honest Empty State for Posture Metrics (Phase 7) */}
      <StatusBanner
        variant="empty"
        title="Security Posture & Threat Analytics Pending Phase 2–7"
        description="No synthetic telemetry or mock threat counts are displayed. Live URL, file, email, login anomaly, and posture metrics will populate directly from PostgreSQL once Phases 2–7 are implemented."
        actionLabel="Inspect Threat Intel Spec"
        onAction={() => onNavigateModule("threat-intelligence")}
      />

      {/* Active Security Controls + Module Roadmap Matrix */}
      <div className="grid gap-6 lg:grid-cols-5">
        <Card className="lg:col-span-2">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-emerald-400" />
            <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
              Phase 1 Active Security Controls
            </h3>
          </div>
          <ul className="mt-4 space-y-2.5">
            {(architecture?.security_controls ?? [
              "Strict Pydantic environment & secret validation",
              "Defensive HTTP security headers",
              "Request ID correlation & secret-redacted logging",
              "Sliding-window rate limiting middleware",
              "Async SQLAlchemy + Alembic migration harness",
            ]).map((control) => (
              <li key={control} className="flex items-start gap-2.5 text-xs text-slate-300">
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                <span>{control}</span>
              </li>
            ))}
          </ul>
        </Card>

        <Card className="lg:col-span-3">
          <div className="flex items-center justify-between">
            <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
              Platform Module Architecture
            </h3>
            <span className="font-mono text-xs text-slate-400">
              {architecture ? `${architecture.modules.length} modules` : "10 modules"}
            </span>
          </div>

          <div className="mt-4 divide-y divide-slate-800/70">
            {(architecture?.modules ?? []).map((mod) => {
              const targetNav: NavSectionId = validNavIds.has(mod.id)
                ? (mod.id as NavSectionId)
                : "settings";
              return (
                <div
                  key={mod.id}
                  className="flex flex-col gap-2 py-3 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-medium text-slate-100">{mod.name}</span>
                      <Badge tone={mod.status === "scaffolded" ? "emerald" : "neutral"}>
                        Phase {mod.target_phase}
                      </Badge>
                    </div>
                    <p className="mt-0.5 truncate font-mono text-[11px] text-slate-400">
                      {mod.route_prefix}
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={() => onNavigateModule(targetNav)}
                    className="inline-flex shrink-0 items-center gap-1 self-start rounded-lg border border-slate-800 bg-slate-900/70 px-2.5 py-1.5 text-xs font-medium text-slate-300 transition hover:border-emerald-500/40 hover:text-emerald-300 sm:self-center"
                  >
                    <span>View Spec</span>
                    <ArrowRight className="h-3 w-3" />
                  </button>
                </div>
              );
            })}

            {!architecture && !isLoading ? (
              <p className="py-3 text-xs text-slate-400">
                Connect to the FastAPI backend to load live module architecture metadata.
              </p>
            ) : null}
          </div>
        </Card>
      </div>
    </div>
  );
}
