import { motion, useReducedMotion } from "framer-motion";
import {
  Activity,
  ArrowRight,
  Brain,
  CheckCircle2,
  Database,
  Download,
  Layers,
  Lock,
  Radar,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { InvestigationTimeline } from "../../components/investigation/InvestigationTimeline";
import { AnimatedCounter, ScrollReveal, TextReveal } from "../../components/ui/AnimatedText";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";
import { SkeletonCard } from "../../components/ui/MotionPrimitives";
import { StatusBanner } from "../../components/ui/StatusBanner";
import { dashboardApi, reportsApi } from "../../lib/api";
import { cn } from "../../lib/cn";
import type { RoleName, UserSummary, WorkspaceSummary } from "../../types/auth";
import type { DashboardOverviewResponse } from "../../types/intelligence";
import type { NavSectionId } from "../../types/navigation";
import type {
  ArchitectureStatusResponse,
  HealthResponse,
  ReadinessResponse,
} from "../../types/system";

interface OverviewWorkspaceProps {
  user: UserSummary;
  activeWorkspace: WorkspaceSummary;
  activeRole: RoleName;
  health: HealthResponse | null;
  readiness: ReadinessResponse | null;
  architecture: ArchitectureStatusResponse | null;
  isLoading: boolean;
  error: string | null;
  onRetry: () => void;
  onNavigateModule: (sectionId: NavSectionId) => void;
  onPivotThreatLookup?: (query: string) => void;
}

type OverviewTab = "analytics" | "timeline" | "architecture";

export function OverviewWorkspace({
  user,
  activeWorkspace,
  activeRole,
  health,
  readiness,
  architecture,
  isLoading,
  error,
  onRetry,
  onNavigateModule,
  onPivotThreatLookup,
}: OverviewWorkspaceProps) {
  const prefersReduced = useReducedMotion();
  const [overview, setOverview] = useState<DashboardOverviewResponse | null>(null);
  const [overviewLoading, setOverviewLoading] = useState(true);
  const [exportingPdf, setExportingPdf] = useState(false);
  const [activeTab, setActiveTab] = useState<OverviewTab>("analytics");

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

  const loadOverview = useCallback(async () => {
    setOverviewLoading(true);
    try {
      const data = await dashboardApi.getOverview();
      setOverview(data);
    } catch {
      setOverview(null);
    } finally {
      setOverviewLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview, activeWorkspace.id]);

  const postureScore = overview?.posture_score ?? activeWorkspace.posture_score ?? 100;
  const postureGrade = overview?.posture_grade ?? "Strong";
  const ringCircumference = 2 * Math.PI * 34;
  const ringOffset = ringCircumference - (Math.max(0, Math.min(100, postureScore)) / 100) * ringCircumference;

  const severityChartData = overview
    ? [
        { level: "Low", count: overview.severity_distribution.low },
        { level: "Medium", count: overview.severity_distribution.medium },
        { level: "High", count: overview.severity_distribution.high },
        { level: "Critical", count: overview.severity_distribution.critical },
      ]
    : [];

  const totalInspected = overview
    ? overview.module_counts.url_scans +
      overview.module_counts.file_scans +
      overview.module_counts.email_scans
    : 0;

  return (
    <div className="space-y-6">
      {isLoading && !health ? (
        <StatusBanner
          variant="loading"
          title="Connecting to ShadowTrace Backend"
          description="Probing /api/health, /api/ready, and /api/dashboard/overview..."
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

      {/* Hero Posture & Workspace Command Center */}
      <Card elevated tilt glow="emerald" className="border-slate-700/60">
        <div className="flex flex-col gap-5 md:flex-row md:items-center md:justify-between">
          <div className="max-w-2xl space-y-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="emerald">
                {health ? health.phase : "ShadowTrace Threat Intel Platform"}
              </Badge>
              <Badge tone="blue">{health ? `v${health.version}` : "Awaiting API"}</Badge>
              <Badge tone="neutral">
                {activeWorkspace.name} · {activeRole}
              </Badge>
            </div>

            <TextReveal
              as="h2"
              text="Platform Foundation & Runtime Telemetry"
              gradient
              className="font-[var(--font-display)] text-2xl font-bold tracking-tight sm:text-[26px]"
            />

            <p className="text-sm leading-relaxed text-slate-400">
              Signed in as <span className="text-slate-200">{user.full_name}</span> ({user.email}).
              All telemetry below is computed directly from live database scans, correlated IOCs,
              and trained ML classifiers in this workspace.
            </p>
            {overview?.posture_factors ? (
              <div className="flex flex-wrap gap-1.5 pt-1">
                {overview.posture_factors.slice(0, 3).map((factor) => (
                  <span
                    key={factor}
                    className="rounded-lg border border-slate-800 bg-[#05070b]/90 px-2.5 py-1 font-mono text-[11px] text-slate-300"
                  >
                    {factor}
                  </span>
                ))}
              </div>
            ) : null}
          </div>

          <div className="flex shrink-0 items-center gap-4 rounded-2xl border border-slate-800/90 bg-[#05070b]/95 px-5 py-4 shadow-inner">
            <div className="relative flex h-20 w-20 items-center justify-center">
              <svg viewBox="0 0 80 80" className="h-20 w-20 -rotate-90">
                <circle
                  cx="40"
                  cy="40"
                  r="34"
                  fill="none"
                  stroke="rgba(30, 41, 59, 0.7)"
                  strokeWidth="6"
                />
                <motion.circle
                  cx="40"
                  cy="40"
                  r="34"
                  fill="none"
                  stroke={
                    postureScore >= 85
                      ? "#34d399"
                      : postureScore >= 65
                        ? "#22d3ee"
                        : postureScore >= 40
                          ? "#fbbf24"
                          : "#f43f5e"
                  }
                  strokeWidth="6"
                  strokeLinecap="round"
                  strokeDasharray={ringCircumference}
                  initial={prefersReduced ? false : { strokeDashoffset: ringCircumference }}
                  animate={{ strokeDashoffset: ringOffset }}
                  transition={{ duration: 0.9, ease: [0.22, 1, 0.36, 1] }}
                />
              </svg>
              <div
                className={cn(
                  "absolute font-[var(--font-display)] text-2xl font-bold tabular-nums",
                  postureScore >= 85
                    ? "text-emerald-400"
                    : postureScore >= 65
                      ? "text-cyan-300"
                      : postureScore >= 40
                        ? "text-amber-300"
                        : "text-rose-400",
                )}
              >
                <AnimatedCounter value={postureScore} />
              </div>
            </div>

            <div className="space-y-1.5 text-xs">
              <div className="font-semibold text-slate-100">Security Posture</div>
              <Badge
                tone={
                  postureGrade === "Strong"
                    ? "emerald"
                    : postureGrade === "Guarded"
                      ? "blue"
                      : postureGrade === "Elevated"
                        ? "amber"
                        : "red"
                }
              >
                {postureGrade}
              </Badge>
              <div className="flex flex-wrap items-center gap-3 pt-0.5">
                <button
                  type="button"
                  onClick={() => onNavigateModule("threat-intelligence")}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-300 hover:text-sky-200"
                >
                  <ShieldCheck className="h-3 w-3" />
                  <span>Inspect IOCs</span>
                </button>
                <button
                  type="button"
                  disabled={exportingPdf}
                  onClick={() => {
                    setExportingPdf(true);
                    void reportsApi
                      .downloadWorkspacePdf()
                      .then((blob) => {
                        const url = URL.createObjectURL(blob);
                        const a = document.createElement("a");
                        a.href = url;
                        a.download = "shadowtrace-workspace-posture.pdf";
                        document.body.appendChild(a);
                        a.click();
                        a.remove();
                        URL.revokeObjectURL(url);
                      })
                      .catch(() => {})
                      .finally(() => setExportingPdf(false));
                  }}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-300 hover:text-emerald-200 disabled:opacity-50"
                >
                  <Download className="h-3 w-3" />
                  <span>{exportingPdf ? "Exporting..." : "Executive PDF"}</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      </Card>

      {/* Live Workspace KPIs */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card tilt glow="emerald">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Inspected Artifacts</span>
            <Radar className="h-4 w-4 text-emerald-400" />
          </div>
          <p className="mt-2 font-[var(--font-display)] text-2xl font-bold text-slate-100">
            {overviewLoading && !overview ? "…" : <AnimatedCounter value={totalInspected} />}
          </p>
          <p className="mt-1 font-mono text-[11px] text-slate-400">
            URL {overview?.module_counts.url_scans ?? 0} · File{" "}
            {overview?.module_counts.file_scans ?? 0} · Email{" "}
            {overview?.module_counts.email_scans ?? 0}
          </p>
        </Card>

        <Card tilt glow="cyan">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Login Anomalies</span>
            <Activity className="h-4 w-4 text-cyan-300" />
          </div>
          <p className="mt-2 font-[var(--font-display)] text-2xl font-bold text-slate-100">
            {overviewLoading && !overview ? (
              "…"
            ) : (
              <AnimatedCounter value={overview?.module_counts.anomalous_logins ?? 0} />
            )}
          </p>
          <p className="mt-1 font-mono text-[11px] text-slate-400">
            Out of {overview?.module_counts.login_events ?? 0} ingested login events
          </p>
        </Card>

        <Card tilt glow="emerald">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Tracked IOCs</span>
            <ShieldAlert className="h-4 w-4 text-amber-400" />
          </div>
          <p className="mt-2 font-[var(--font-display)] text-2xl font-bold text-slate-100">
            {overviewLoading && !overview ? (
              "…"
            ) : (
              <AnimatedCounter value={overview?.module_counts.total_iocs ?? 0} />
            )}
          </p>
          <p className="mt-1 font-mono text-[11px] text-slate-400">
            {overview?.module_counts.confirmed_malicious_iocs ?? 0} confirmed malicious
          </p>
        </Card>

        <Card tilt glow="cyan">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Open Incidents</span>
            <Lock className="h-4 w-4 text-rose-400" />
          </div>
          <p className="mt-2 font-[var(--font-display)] text-2xl font-bold text-slate-100">
            {overviewLoading && !overview ? (
              "…"
            ) : (
              <AnimatedCounter value={overview?.module_counts.open_incidents ?? 0} />
            )}
          </p>
          <p className="mt-1 font-mono text-[11px] text-slate-400">
            {overview?.module_counts.unread_notifications ?? 0} unread alerts
          </p>
        </Card>
      </div>

      {/* Smooth Tab Navigation between Telemetry, Timeline, and Architecture */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          role="tablist"
          aria-label="Overview sections"
          className="inline-flex rounded-xl border border-slate-800/90 bg-[#070a10] p-1 text-xs"
        >
          {(
            [
              { id: "analytics", label: "Telemetry & Trends" },
              { id: "timeline", label: "Investigation Timeline" },
              { id: "architecture", label: "System & Architecture" },
            ] as const
          ).map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setActiveTab(tab.id)}
                className={cn(
                  "relative rounded-lg px-3.5 py-1.5 font-medium transition-colors",
                  active ? "text-emerald-200" : "text-slate-400 hover:text-slate-200",
                )}
              >
                {active ? (
                  <motion.span
                    layoutId={prefersReduced ? undefined : "overview-tab-pill"}
                    transition={{ type: "spring", stiffness: 360, damping: 32 }}
                    className="absolute inset-0 rounded-lg border border-emerald-500/30 bg-emerald-500/12"
                  />
                ) : null}
                <span className="relative z-10">{tab.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {activeTab === "analytics" ? (
          <motion.div
            key="analytics"
            initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: prefersReduced ? 0 : 0.18 }}
            className="space-y-6"
          >
            {overviewLoading && !overview ? (
              <div className="grid gap-6 lg:grid-cols-3">
                <SkeletonCard rows={5} className="lg:col-span-2" />
                <SkeletonCard rows={5} />
              </div>
            ) : overview ? (
              <div className="grid gap-6 lg:grid-cols-3">
                <Card className="lg:col-span-2" glow="emerald">
                  <div className="flex items-center justify-between">
                    <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                      14-Day Threat & Scan Activity
                    </h3>
                    <span className="font-mono text-[11px] text-slate-400">
                      Malicious: {overview.classification_totals.malicious} · Suspicious:{" "}
                      {overview.classification_totals.suspicious}
                    </span>
                  </div>
                  <div className="mt-4 h-52 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={overview.activity_trend}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                        <XAxis
                          dataKey="date"
                          stroke="#94a3b8"
                          fontSize={10}
                          tickFormatter={(v) => String(v).slice(5)}
                        />
                        <YAxis stroke="#94a3b8" fontSize={10} allowDecimals={false} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: "#0a0c10",
                            borderColor: "#1e293b",
                            fontSize: "12px",
                          }}
                        />
                        <Area
                          type="monotone"
                          dataKey="url"
                          name="URLs"
                          stroke="#10b981"
                          fill="#10b981"
                          fillOpacity={0.18}
                        />
                        <Area
                          type="monotone"
                          dataKey="email"
                          name="Emails"
                          stroke="#22d3ee"
                          fill="#22d3ee"
                          fillOpacity={0.18}
                        />
                        <Area
                          type="monotone"
                          dataKey="file"
                          name="Files"
                          stroke="#f59e0b"
                          fill="#f59e0b"
                          fillOpacity={0.18}
                        />
                        <Area
                          type="monotone"
                          dataKey="login_anomalies"
                          name="Login Anomalies"
                          stroke="#f43f5e"
                          fill="#f43f5e"
                          fillOpacity={0.2}
                        />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </Card>

                <Card glow="cyan">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <Brain className="h-4 w-4 text-cyan-300" />
                      <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                        IOC Severity & ML Engine
                      </h3>
                    </div>
                  </div>

                  <div className="mt-3 h-32 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={severityChartData}>
                        <XAxis dataKey="level" stroke="#94a3b8" fontSize={10} />
                        <YAxis stroke="#94a3b8" fontSize={10} allowDecimals={false} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: "#0a0c10",
                            borderColor: "#1e293b",
                            fontSize: "11px",
                          }}
                        />
                        <Bar dataKey="count" fill="#22d3ee" radius={[4, 4, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>

                  <div className="mt-3 space-y-2 border-t border-slate-800/80 pt-3 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">URL XGBoost</span>
                      <Badge
                        tone={
                          overview.ml_models.url_classifier.status === "active"
                            ? "emerald"
                            : "amber"
                        }
                      >
                        {overview.ml_models.url_classifier.metrics?.model_version ??
                          overview.ml_models.url_classifier.status}
                      </Badge>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">Login IsolationForest</span>
                      <Badge
                        tone={
                          overview.ml_models.login_anomaly_detector.status === "active"
                            ? "emerald"
                            : "amber"
                        }
                      >
                        {overview.ml_models.login_anomaly_detector.metrics?.model_version ??
                          overview.ml_models.login_anomaly_detector.status}
                      </Badge>
                    </div>
                  </div>
                </Card>
              </div>
            ) : null}

            {/* Recent Correlated Incidents & Threat Indicators */}
            {overview && (overview.recent_incidents.length > 0 || overview.recent_iocs.length > 0) ? (
              <ScrollReveal>
                <div className="grid gap-6 lg:grid-cols-2">
                  <Card>
                    <div className="flex items-center justify-between">
                      <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                        Recent Correlated Incidents
                      </h3>
                      <button
                        type="button"
                        onClick={() => onNavigateModule("incident-reports")}
                        className="text-[11px] font-medium text-sky-300 hover:underline"
                      >
                        Triage All
                      </button>
                    </div>
                    {overview.recent_incidents.length === 0 ? (
                      <p className="mt-3 text-xs text-slate-400">
                        No active incidents recorded yet.
                      </p>
                    ) : (
                      <div className="mt-3 space-y-2">
                        {overview.recent_incidents.map((inc) => (
                          <div
                            key={inc.id}
                            className="flex items-center justify-between gap-2 rounded-xl border border-slate-800/80 bg-[#05070b] px-3 py-2 text-xs transition hover:border-rose-500/30"
                          >
                            <div className="min-w-0">
                              <p className="truncate font-medium text-slate-200">{inc.title}</p>
                              <p className="font-mono text-[10px] text-slate-400">
                                Risk {inc.risk_score}/100 · {inc.status}
                              </p>
                            </div>
                            <Badge
                              tone={
                                inc.severity === "critical" || inc.severity === "high"
                                  ? "red"
                                  : "amber"
                              }
                            >
                              {inc.severity}
                            </Badge>
                          </div>
                        ))}
                      </div>
                    )}
                  </Card>

                  <Card>
                    <div className="flex items-center justify-between">
                      <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                        Recent Threat Indicators (IOCs)
                      </h3>
                      <button
                        type="button"
                        onClick={() => onNavigateModule("threat-intelligence")}
                        className="text-[11px] font-medium text-emerald-300 hover:underline"
                      >
                        Open Registry
                      </button>
                    </div>
                    {overview.recent_iocs.length === 0 ? (
                      <p className="mt-3 text-xs text-slate-400">
                        No threat indicators recorded yet.
                      </p>
                    ) : (
                      <div className="mt-3 space-y-2">
                        {overview.recent_iocs.map((ioc) => (
                          <div
                            key={ioc.id}
                            className="flex items-center justify-between gap-2 rounded-xl border border-slate-800/80 bg-[#05070b] px-3 py-2 text-xs transition hover:border-cyan-400/30"
                          >
                            <div className="min-w-0">
                              <p className="truncate font-mono text-slate-200">
                                [{ioc.ioc_type.toUpperCase()}] {ioc.ioc_value}
                              </p>
                              <p className="text-[10px] text-slate-400">
                                {ioc.category} · {ioc.source}
                              </p>
                            </div>
                            <div className="flex shrink-0 items-center gap-1.5">
                              <Badge
                                tone={
                                  ioc.severity === "critical" || ioc.severity === "high"
                                    ? "red"
                                    : "amber"
                                }
                              >
                                {ioc.severity}
                              </Badge>
                              {onPivotThreatLookup ? (
                                <button
                                  type="button"
                                  onClick={() => onPivotThreatLookup(ioc.ioc_value)}
                                  title="Pivot across workspace"
                                  className="rounded-lg border border-slate-800 p-1 text-sky-300 hover:border-sky-500/40"
                                >
                                  <Search className="h-3 w-3" />
                                </button>
                              ) : null}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </Card>
                </div>
              </ScrollReveal>
            ) : null}
          </motion.div>
        ) : activeTab === "timeline" ? (
          <motion.div
            key="timeline"
            initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: prefersReduced ? 0 : 0.18 }}
          >
            <InvestigationTimeline
              workspaceId={activeWorkspace.id}
              onNavigateModule={onNavigateModule}
            />
          </motion.div>
        ) : (
          <motion.div
            key="architecture"
            initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: prefersReduced ? 0 : 0.18 }}
            className="space-y-6"
          >
            <div className="grid gap-4 sm:grid-cols-3">
              <Card tilt>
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

              <Card tilt>
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-slate-400">Database Probe</span>
                  <Database className="h-4 w-4 text-cyan-300" />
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

              <Card tilt>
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
          </motion.div>
        )}

      {/* Active Security Controls + Module Matrix (always visible below for fast navigation & probe visibility) */}
      <ScrollReveal>
        <div className="grid gap-6 lg:grid-cols-5">
          <Card className="lg:col-span-2">
            <div className="flex items-center gap-2">
              <Lock className="h-4 w-4 text-emerald-400" />
              <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                Active Security Controls
              </h3>
            </div>
            <ul className="mt-4 space-y-2.5">
              {(
                architecture?.security_controls ?? [
                  "Strict Pydantic environment & secret validation",
                  "Defensive HTTP security headers",
                  "Request ID correlation & secret-redacted logging",
                  "Argon2id hashing & JWT refresh rotation",
                  "Workspace RBAC & append-only audit ledger",
                ]
              ).map((control) => (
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
                const isActive = mod.status === "active";
                const isScaffolded = mod.status === "scaffolded";
                return (
                  <div
                    key={mod.id}
                    className="flex flex-col gap-2 py-3 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-medium text-slate-100">{mod.name}</span>
                        <Badge tone={isActive ? "emerald" : isScaffolded ? "blue" : "neutral"}>
                          {isActive ? `Active · P${mod.target_phase}` : `Phase ${mod.target_phase}`}
                        </Badge>
                      </div>
                      <p className="mt-0.5 truncate font-mono text-[11px] text-slate-400">
                        {mod.route_prefix}
                      </p>
                    </div>

                    <button
                      type="button"
                      onClick={() => onNavigateModule(targetNav)}
                      className="inline-flex shrink-0 items-center gap-1 self-start rounded-lg border border-slate-800 bg-[#05070b] px-2.5 py-1.5 text-xs font-medium text-slate-300 transition hover:border-emerald-500/40 hover:text-emerald-300 sm:self-center"
                    >
                      <span>{isActive ? "Open" : "View Spec"}</span>
                      <ArrowRight className="h-3 w-3" />
                    </button>
                  </div>
                );
              })}
            </div>
          </Card>
        </div>
      </ScrollReveal>
    </div>
  );
}
