import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import {
  Activity,
  ArrowRight,
  Brain,
  CheckCircle2,
  ChevronDown,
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
  const [overviewError, setOverviewError] = useState<string | null>(null);
  const [trendDays, setTrendDays] = useState<7 | 14 | 30>(14);
  const [liveSync, setLiveSync] = useState(true);
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(null);
  const [exportingPdf, setExportingPdf] = useState(false);
  const [activeTab, setActiveTab] = useState<OverviewTab>("analytics");
  const [expandedModuleId, setExpandedModuleId] = useState<string | null>(null);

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

  const loadOverview = useCallback(async (daysWindow: 7 | 14 | 30 = trendDays) => {
    setOverviewLoading(true);
    setOverviewError(null);
    try {
      const data = await dashboardApi.getOverview(daysWindow);
      setOverview(data);
      setLastSyncedAt(new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }));
    } catch (err) {
      setOverviewError(
        err instanceof Error ? err.message : "Failed to load workspace dashboard telemetry.",
      );
    } finally {
      setOverviewLoading(false);
    }
  }, [trendDays]);

  useEffect(() => {
    void loadOverview(trendDays);
  }, [loadOverview, trendDays, activeWorkspace.id]);

  useEffect(() => {
    if (!liveSync) {
      return;
    }
    const timer = window.setInterval(() => {
      if (typeof document !== "undefined" && document.visibilityState === "visible") {
        void loadOverview(trendDays);
      }
    }, 30000);
    return () => window.clearInterval(timer);
  }, [liveSync, loadOverview, trendDays]);

  const postureScore = overview?.posture_score ?? activeWorkspace.posture_score ?? 100;
  const postureGrade = overview?.posture_grade ?? "Strong";
  const ringCircumference = 2 * Math.PI * 34;
  const ringOffset =
    ringCircumference - (Math.max(0, Math.min(100, postureScore)) / 100) * ringCircumference;

  const severityChartData = overview?.severity_distribution
    ? [
        { level: "Low", count: overview.severity_distribution.low ?? 0 },
        { level: "Medium", count: overview.severity_distribution.medium ?? 0 },
        { level: "High", count: overview.severity_distribution.high ?? 0 },
        { level: "Critical", count: overview.severity_distribution.critical ?? 0 },
      ]
    : [];

  const totalInspected = overview?.module_counts
    ? (overview.module_counts.url_scans ?? 0) +
      (overview.module_counts.file_scans ?? 0) +
      (overview.module_counts.email_scans ?? 0)
    : 0;

  const totalVerdicts = overview?.classification_totals
    ? (overview.classification_totals.benign ?? 0) +
      (overview.classification_totals.suspicious ?? 0) +
      (overview.classification_totals.malicious ?? 0)
    : 0;
  const flaggedRate =
    totalVerdicts > 0 && overview?.classification_totals
      ? Math.round(
          (((overview.classification_totals.suspicious ?? 0) +
            (overview.classification_totals.malicious ?? 0)) /
            totalVerdicts) *
            100,
        )
      : 0;
  const anomalyRate =
    overview?.module_counts && (overview.module_counts.login_events ?? 0) > 0
      ? Math.round(
          ((overview.module_counts.anomalous_logins ?? 0) / overview.module_counts.login_events) *
            100,
        )
      : 0;

  return (
    <div className="min-w-0 space-y-8 overflow-x-hidden">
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

      {overviewError ? (
        <StatusBanner
          variant="error"
          title="Dashboard Telemetry Unavailable"
          description={overviewError}
          actionLabel="Retry Telemetry"
          onAction={() => void loadOverview(trendDays)}
        />
      ) : null}

      {/* Editorial Command Masthead (Asymmetrical Split — no repetitive wrapper card) */}
      <section className="grid gap-6 border-b border-slate-800/80 pb-7 lg:grid-cols-12 lg:items-center">
        <div className="min-w-0 space-y-3 lg:col-span-8">
          <div className="flex flex-wrap items-center gap-2.5 font-mono text-[11px]">
            <span className="inline-flex items-center gap-1.5 text-emerald-300">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
              <span>{activeWorkspace.name}</span>
            </span>
            <span className="text-slate-600">/</span>
            <span className="uppercase text-cyan-300">{activeRole}</span>
            {health ? (
              <>
                <span className="text-slate-600">/</span>
                <span className="text-slate-400">v{health.version}</span>
              </>
            ) : null}
          </div>

          <TextReveal
            as="h2"
            text="Platform Foundation & Runtime Telemetry"
            accent="cyan-sheen"
            variant="slide-right"
            className="font-[var(--font-display)] text-2xl font-bold tracking-tight sm:text-3xl lg:text-[34px]"
          />

          <p className="max-w-2xl text-xs leading-relaxed text-slate-400 sm:text-sm">
            Operator <span className="font-medium text-slate-200">{user.full_name}</span> (
            <span className="font-mono text-slate-300">{user.email}</span>) — live database scans,
            correlated IOCs, and trained ML detectors scoped to this tenant.
          </p>

          {overview?.posture_factors && overview.posture_factors.length > 0 ? (
            <div className="flex flex-wrap gap-2 pt-1">
              {overview.posture_factors.slice(0, 3).map((factor) => (
                <span
                  key={factor}
                  className="border-l-2 border-orange-400/70 bg-[#090d14] px-2.5 py-1 font-mono text-[11px] text-slate-300"
                >
                  {factor}
                </span>
              ))}
            </div>
          ) : null}
        </div>

        {/* Security Posture Radial Gauge */}
        <div className="min-w-0 lg:col-span-4">
          <Card elevated tilt accentTop="emerald" glow="emerald" className="p-4 sm:p-5">
            <div className="flex items-center gap-4">
              <div className="relative flex h-20 w-20 shrink-0 items-center justify-center">
                <svg viewBox="0 0 80 80" className="h-20 w-20 -rotate-90">
                  <circle
                    cx="40"
                    cy="40"
                    r="34"
                    fill="none"
                    stroke="rgba(30, 41, 59, 0.7)"
                    strokeWidth="5.5"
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
                            ? "#fb923c"
                            : "#f43f5e"
                    }
                    strokeWidth="5.5"
                    strokeLinecap="round"
                    strokeDasharray={ringCircumference}
                    initial={prefersReduced ? false : { strokeDashoffset: ringCircumference }}
                    animate={{ strokeDashoffset: ringOffset }}
                    transition={{ duration: 0.9, ease: [0.22, 1, 0.36, 1] }}
                  />
                </svg>
                <div
                  className={cn(
                    "absolute font-[var(--font-display)] text-2xl font-extrabold tabular-nums",
                    postureScore >= 85
                      ? "text-emerald-400"
                      : postureScore >= 65
                        ? "text-cyan-300"
                        : postureScore >= 40
                          ? "text-orange-300"
                          : "text-rose-400",
                  )}
                >
                  <AnimatedCounter value={postureScore} />
                </div>
              </div>

              <div className="min-w-0 flex-1 space-y-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-[var(--font-display)] font-semibold text-slate-100">
                    Security Posture
                  </span>
                  <Badge
                    tone={
                      postureGrade === "Strong"
                        ? "emerald"
                        : postureGrade === "Guarded"
                          ? "cyan"
                          : postureGrade === "Elevated"
                            ? "orange"
                            : "red"
                    }
                  >
                    {postureGrade}
                  </Badge>
                </div>

                <div className="flex flex-wrap items-center gap-3 pt-1">
                  <button
                    type="button"
                    onClick={() => onNavigateModule("threat-intelligence")}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-cyan-300 transition hover:text-cyan-200"
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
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
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-300 transition hover:text-emerald-200 disabled:opacity-50"
                  >
                    <Download className="h-3.5 w-3.5" />
                    <span>{exportingPdf ? "Exporting..." : "Executive PDF"}</span>
                  </button>
                </div>
              </div>
            </div>
          </Card>
        </div>
      </section>

      {/* Architectural 4-Cell Telemetry Ledger (Single crisp strip instead of 4 identical cards) */}
      <section className="st-panel grid grid-cols-1 divide-y divide-slate-800/80 overflow-hidden rounded-xl sm:grid-cols-2 sm:divide-x sm:divide-y-0 lg:grid-cols-4">
        <div className="p-5">
          <div className="flex items-center justify-between font-mono text-[11px] uppercase tracking-wider text-slate-400">
            <span>Inspected Artifacts</span>
            <Radar className="h-4 w-4 text-emerald-400" />
          </div>
          <p className="mt-2 font-[var(--font-display)] text-3xl font-extrabold text-emerald-300">
            {overviewLoading && !overview ? "…" : <AnimatedCounter value={totalInspected} />}
          </p>
          <p className="mt-1.5 font-mono text-[11px] text-slate-400">
            URL {overview?.module_counts.url_scans ?? 0} · File{" "}
            {overview?.module_counts.file_scans ?? 0} · Email{" "}
            {overview?.module_counts.email_scans ?? 0}
          </p>
        </div>

        <div className="p-5 sm:border-t-0">
          <div className="flex items-center justify-between font-mono text-[11px] uppercase tracking-wider text-slate-400">
            <span>Login Anomalies</span>
            <Activity className="h-4 w-4 text-cyan-400" />
          </div>
          <p className="mt-2 font-[var(--font-display)] text-3xl font-extrabold text-cyan-300">
            {overviewLoading && !overview ? (
              "…"
            ) : (
              <AnimatedCounter value={overview?.module_counts.anomalous_logins ?? 0} />
            )}
          </p>
          <p className="mt-1.5 font-mono text-[11px] text-slate-400">
            Across {overview?.module_counts.login_events ?? 0} ingested login events
          </p>
        </div>

        <div className="p-5 sm:border-t lg:border-t-0">
          <div className="flex items-center justify-between font-mono text-[11px] uppercase tracking-wider text-slate-400">
            <span>Tracked IOCs</span>
            <ShieldAlert className="h-4 w-4 text-orange-400" />
          </div>
          <p className="mt-2 font-[var(--font-display)] text-3xl font-extrabold text-orange-300">
            {overviewLoading && !overview ? (
              "…"
            ) : (
              <AnimatedCounter value={overview?.module_counts.total_iocs ?? 0} />
            )}
          </p>
          <p className="mt-1.5 font-mono text-[11px] text-slate-400">
            {overview?.module_counts.confirmed_malicious_iocs ?? 0} confirmed malicious
          </p>
        </div>

        <div className="p-5 sm:border-t lg:border-t-0">
          <div className="flex items-center justify-between font-mono text-[11px] uppercase tracking-wider text-slate-400">
            <span>Open Incidents</span>
            <Lock className="h-4 w-4 text-lime-400" />
          </div>
          <p className="mt-2 font-[var(--font-display)] text-3xl font-extrabold text-lime-300">
            {overviewLoading && !overview ? (
              "…"
            ) : (
              <AnimatedCounter value={overview?.module_counts.open_incidents ?? 0} />
            )}
          </p>
          <p className="mt-1.5 font-mono text-[11px] text-slate-400">
            {overview?.module_counts.unread_notifications ?? 0} unread security alerts
          </p>
        </div>
      </section>

      {/* Underline Tab Bar */}
      <div className="border-b border-slate-800/80">
        <div role="tablist" aria-label="Overview sections" className="flex flex-wrap gap-6 text-xs">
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
                  "relative pb-3 font-[var(--font-display)] text-[13px] font-semibold transition-colors",
                  active ? "text-emerald-300" : "text-slate-400 hover:text-slate-200",
                )}
              >
                <span>{tab.label}</span>
                {active ? (
                  <motion.span
                    layoutId={prefersReduced ? undefined : "overview-tab-underline"}
                    transition={{ type: "spring", stiffness: 380, damping: 32 }}
                    className="absolute right-0 bottom-0 left-0 h-0.5 rounded-full bg-gradient-to-r from-emerald-400 via-lime-400 to-cyan-400"
                  />
                ) : null}
              </button>
            );
          })}
        </div>
      </div>

      {activeTab === "analytics" ? (
          <motion.div
            key="analytics"
            initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: -6 }}
            transition={{ duration: prefersReduced ? 0 : 0.2, ease: [0.22, 1, 0.36, 1] }}
            className="space-y-6"
          >
            {overviewLoading && !overview ? (
              <div className="grid gap-6 lg:grid-cols-12">
                <SkeletonCard rows={5} className="lg:col-span-8" />
                <SkeletonCard rows={5} className="lg:col-span-4" />
              </div>
            ) : overview ? (
              <div className="grid gap-6 lg:grid-cols-12">
                <Card className="min-w-0 lg:col-span-8" glow="emerald" accentTop="emerald">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                        {trendDays}-Day Threat & Scan Activity
                      </h3>
                      <p className="text-[11px] text-slate-500">
                        Multi-pipeline telemetry across URLs, emails, static binaries, and auth logs
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2.5 font-mono text-[11px]">
                      <div
                        role="group"
                        aria-label="Activity trend window"
                        className="inline-flex rounded-lg border border-slate-800 bg-[#05070b] p-0.5"
                      >
                        {([7, 14, 30] as const).map((daysOption) => (
                          <button
                            key={daysOption}
                            type="button"
                            onClick={() => setTrendDays(daysOption)}
                            className={cn(
                              "rounded-md px-2 py-0.5 text-[10px] font-semibold transition",
                              trendDays === daysOption
                                ? "bg-emerald-500/20 text-emerald-300"
                                : "text-slate-400 hover:text-slate-200",
                            )}
                          >
                            {daysOption}D
                          </button>
                        ))}
                      </div>
                      <button
                        type="button"
                        onClick={() => setLiveSync((prev) => !prev)}
                        title={lastSyncedAt ? `Last synced ${lastSyncedAt}` : "Toggle 30s live telemetry sync"}
                        className={cn(
                          "inline-flex items-center gap-1.5 rounded-lg border px-2 py-0.5 text-[10px] transition",
                          liveSync
                            ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                            : "border-slate-800 bg-[#05070b] text-slate-400",
                        )}
                      >
                        <span
                          className={cn(
                            "h-1.5 w-1.5 rounded-full",
                            liveSync ? "animate-pulse bg-emerald-400" : "bg-slate-600",
                          )}
                        />
                        <span>{liveSync ? "Live 30s" : "Paused"}</span>
                      </button>
                    </div>
                  </div>
                  <div className="mt-4 h-[220px] w-full min-w-0">
                    <ResponsiveContainer
                      width="100%"
                      height={220}
                      initialDimension={{ width: 560, height: 220 }}
                    >
                      <AreaChart data={overview.activity_trend}>
                        <defs>
                          <linearGradient id="ovUrlGrad" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#10b981" stopOpacity={0.35} />
                            <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                          </linearGradient>
                          <linearGradient id="ovEmailGrad" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.3} />
                            <stop offset="95%" stopColor="#22d3ee" stopOpacity={0} />
                          </linearGradient>
                          <linearGradient id="ovFileGrad" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#fb923c" stopOpacity={0.3} />
                            <stop offset="95%" stopColor="#fb923c" stopOpacity={0} />
                          </linearGradient>
                          <linearGradient id="ovLoginGrad" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.32} />
                            <stop offset="95%" stopColor="#f43f5e" stopOpacity={0} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid strokeDasharray="3 3" stroke="#182232" />
                        <XAxis
                          dataKey="date"
                          stroke="#64748b"
                          fontSize={10}
                          tickFormatter={(v) => String(v).slice(5)}
                        />
                        <YAxis stroke="#64748b" fontSize={10} allowDecimals={false} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: "#080c13",
                            borderColor: "#1e293b",
                            borderRadius: "8px",
                            fontSize: "11px",
                          }}
                        />
                        <Area
                          type="monotone"
                          dataKey="url"
                          name="URLs"
                          stroke="#10b981"
                          strokeWidth={2}
                          animationDuration={420}
                          fill="url(#ovUrlGrad)"
                        />
                        <Area
                          type="monotone"
                          dataKey="email"
                          name="Emails"
                          stroke="#22d3ee"
                          strokeWidth={2}
                          animationDuration={420}
                          fill="url(#ovEmailGrad)"
                        />
                        <Area
                          type="monotone"
                          dataKey="file"
                          name="Files"
                          stroke="#fb923c"
                          strokeWidth={2}
                          animationDuration={420}
                          fill="url(#ovFileGrad)"
                        />
                        <Area
                          type="monotone"
                          dataKey="login_anomalies"
                          name="Login Anomalies"
                          stroke="#f43f5e"
                          strokeWidth={2}
                          animationDuration={420}
                          fill="url(#ovLoginGrad)"
                        />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </Card>

                <Card className="min-w-0 lg:col-span-4" glow="cyan" accentTop="cyan">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <Brain className="h-4 w-4 text-cyan-300" />
                      <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                        IOC Severity & ML Engine
                      </h3>
                    </div>
                  </div>

                  <div className="mt-3 h-[136px] w-full min-w-0">
                    <ResponsiveContainer
                      width="100%"
                      height={136}
                      initialDimension={{ width: 280, height: 136 }}
                    >
                      <BarChart data={severityChartData}>
                        <XAxis dataKey="level" stroke="#64748b" fontSize={10} />
                        <YAxis stroke="#64748b" fontSize={10} allowDecimals={false} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: "#080c13",
                            borderColor: "#1e293b",
                            borderRadius: "8px",
                            fontSize: "11px",
                          }}
                        />
                        <Bar
                          dataKey="count"
                          fill="#22d3ee"
                          animationDuration={420}
                          radius={[4, 4, 0, 0]}
                        />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>

                  <div className="mt-3 space-y-2.5 border-t border-slate-800/80 pt-3 text-xs">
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
                            ? "lime"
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

            {overview ? (
              <div className="st-panel grid gap-5 rounded-xl p-5 lg:grid-cols-12 lg:items-center">
                <div className="min-w-0 space-y-3 lg:col-span-7">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                      Classification Verdict Distribution
                    </h3>
                    <div className="flex flex-wrap items-center gap-3 font-mono text-[11px]">
                      <span className="text-emerald-300">
                        Benign: {overview.classification_totals?.benign ?? 0}
                      </span>
                      <span className="text-orange-300">
                        Suspicious: {overview.classification_totals?.suspicious ?? 0}
                      </span>
                      <span className="text-rose-300">
                        Malicious: {overview.classification_totals?.malicious ?? 0}
                      </span>
                      <span className="text-cyan-300">
                        Flagged Rate: {flaggedRate}%
                      </span>
                      <span className="text-slate-400">
                        Auth Anomaly: {anomalyRate}%
                      </span>
                    </div>
                  </div>
                  <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-slate-800/80">
                    {totalVerdicts > 0 && overview.classification_totals ? (
                      <>
                        <div
                          className="h-full bg-emerald-400 transition-all duration-500"
                          style={{
                            width: `${((overview.classification_totals.benign ?? 0) / totalVerdicts) * 100}%`,
                          }}
                        />
                        <div
                          className="h-full bg-orange-400 transition-all duration-500"
                          style={{
                            width: `${((overview.classification_totals.suspicious ?? 0) / totalVerdicts) * 100}%`,
                          }}
                        />
                        <div
                          className="h-full bg-rose-500 transition-all duration-500"
                          style={{
                            width: `${((overview.classification_totals.malicious ?? 0) / totalVerdicts) * 100}%`,
                          }}
                        />
                      </>
                    ) : (
                      <div className="h-full w-full bg-slate-800" />
                    )}
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-start gap-2 border-t border-slate-800/75 pt-4 lg:col-span-5 lg:justify-end lg:border-t-0 lg:border-l lg:pt-0 lg:pl-5">
                  <span className="mr-1 font-mono text-[10px] uppercase tracking-wider text-slate-400">
                    Quick Triage
                  </span>
                  {(
                    [
                      { id: "url-analyzer", label: "Scan URL" },
                      { id: "file-analyzer", label: "Inspect File" },
                      { id: "email-intelligence", label: "Analyze Email" },
                      { id: "login-monitoring", label: "Audit Logins" },
                    ] as const
                  ).map((action) => (
                    <button
                      key={action.id}
                      type="button"
                      onClick={() => onNavigateModule(action.id)}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-[#05070b] px-2.5 py-1.5 text-[11px] font-medium text-slate-200 transition hover:border-emerald-500/40 hover:text-emerald-300"
                    >
                      <span>{action.label}</span>
                      <ArrowRight className="h-3 w-3 text-slate-500" />
                    </button>
                  ))}
                </div>
              </div>
            ) : null}

            {overview && (overview.recent_incidents.length > 0 || overview.recent_iocs.length > 0) ? (
              <ScrollReveal>
                <div className="grid gap-6 lg:grid-cols-2">
                  <div className="st-panel min-w-0 rounded-xl p-5">
                    <div className="flex items-center justify-between border-b border-slate-800/75 pb-3">
                      <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                        Recent Correlated Incidents
                      </h3>
                      <button
                        type="button"
                        onClick={() => onNavigateModule("incident-reports")}
                        className="text-[11px] font-medium text-cyan-300 hover:underline"
                      >
                        Triage All
                      </button>
                    </div>
                    {overview.recent_incidents.length === 0 ? (
                      <p className="mt-3 text-xs text-slate-400">
                        No active incidents recorded yet.
                      </p>
                    ) : (
                      <div className="mt-2 divide-y divide-slate-800/60">
                        {overview.recent_incidents.map((inc) => (
                          <button
                            key={inc.id}
                            type="button"
                            onClick={() => onNavigateModule("incident-reports")}
                            className="flex w-full items-center justify-between gap-3 rounded-lg px-2 py-2.5 text-left text-xs transition hover:bg-slate-800/40"
                          >
                            <div className="min-w-0">
                              <p className="truncate font-medium text-slate-100">{inc.title}</p>
                              <p className="font-mono text-[10px] text-slate-400">
                                Risk {inc.risk_score}/100 · {inc.status}
                              </p>
                            </div>
                            <Badge
                              tone={
                                inc.severity === "critical" || inc.severity === "high"
                                  ? "red"
                                  : "orange"
                              }
                            >
                              {inc.severity}
                            </Badge>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="st-panel min-w-0 rounded-xl p-5">
                    <div className="flex items-center justify-between border-b border-slate-800/75 pb-3">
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
                      <div className="mt-2 divide-y divide-slate-800/60">
                        {overview.recent_iocs.map((ioc) => (
                          <div
                            key={ioc.id}
                            className="flex items-center justify-between gap-2 py-2.5 text-xs"
                          >
                            <div className="min-w-0">
                              <p className="truncate font-mono text-slate-100">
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
                                    : "orange"
                                }
                              >
                                {ioc.severity}
                              </Badge>
                              {onPivotThreatLookup ? (
                                <button
                                  type="button"
                                  onClick={() => onPivotThreatLookup(ioc.ioc_value)}
                                  title="Pivot across workspace"
                                  className="rounded-md border border-slate-800 bg-[#05070b] p-1 text-cyan-300 hover:border-cyan-400/40"
                                >
                                  <Search className="h-3 w-3" />
                                </button>
                              ) : null}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </ScrollReveal>
            ) : null}
          </motion.div>
        ) : activeTab === "timeline" ? (
          <motion.div
            key="timeline"
            initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: -6 }}
            transition={{ duration: prefersReduced ? 0 : 0.2, ease: [0.22, 1, 0.36, 1] }}
          >
            <InvestigationTimeline
              workspaceId={activeWorkspace.id}
              onNavigateModule={onNavigateModule}
            />
          </motion.div>
        ) : (
          <motion.div
            key="architecture"
            initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: -6 }}
            transition={{ duration: prefersReduced ? 0 : 0.2, ease: [0.22, 1, 0.36, 1] }}
            className="space-y-6"
          >
            <div className="st-panel grid divide-y divide-slate-800/80 rounded-xl sm:grid-cols-3 sm:divide-x sm:divide-y-0">
              <div className="p-5">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
                    API Gateway
                  </span>
                  <Server className="h-4 w-4 text-emerald-400" />
                </div>
                <p className="mt-3 font-[var(--font-display)] text-xl font-bold text-emerald-300">
                  {health ? "Operational" : error ? "Offline" : "Probing..."}
                </p>
                <p className="mt-1 font-mono text-xs text-slate-400">
                  {health ? health.phase : "FastAPI + Uvicorn"}
                </p>
              </div>

              <div className="p-5">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
                    Database Probe
                  </span>
                  <Database className="h-4 w-4 text-cyan-400" />
                </div>
                <p className="mt-3 font-[var(--font-display)] text-xl font-bold text-cyan-300">
                  {readiness?.database.status === "healthy"
                    ? "Healthy"
                    : readiness?.database.status === "unhealthy"
                      ? "Degraded"
                      : "Pending"}
                </p>
                <p className="mt-1 font-mono text-xs text-slate-400">
                  {readiness?.database.driver ?? "SQLAlchemy Async"}
                </p>
              </div>

              <div className="p-5">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
                    Redis Cache / Queue
                  </span>
                  <Layers className="h-4 w-4 text-orange-400" />
                </div>
                <p className="mt-3 font-[var(--font-display)] text-xl font-bold text-slate-100">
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
              </div>
            </div>
          </motion.div>
        )}

      {/* Active Security Controls + Interactive Expandable Module Matrix */}
      <ScrollReveal>
        <section className="grid gap-8 border-t border-slate-800/75 pt-8 lg:grid-cols-12">
          <div className="min-w-0 space-y-4 border-l-2 border-emerald-500/50 pl-5 lg:col-span-5">
            <div className="flex items-center gap-2">
              <Lock className="h-4 w-4 text-emerald-400" />
              <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                Active Security Controls
              </h3>
            </div>
            <ul className="space-y-2.5">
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
          </div>

          <div className="min-w-0 space-y-3 lg:col-span-7">
            <div className="flex items-center justify-between">
              <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                Platform Module Architecture
              </h3>
              <span className="font-mono text-xs text-slate-500">
                {architecture ? `${architecture.modules.length} modules` : "10 modules"}
              </span>
            </div>

            <div className="space-y-2">
              {(architecture?.modules ?? []).map((mod) => {
                const targetNav: NavSectionId = validNavIds.has(mod.id)
                  ? (mod.id as NavSectionId)
                  : "settings";
                const isActive = mod.status === "active";
                const isExpanded = expandedModuleId === mod.id;
                return (
                  <div
                    key={mod.id}
                    className={cn(
                      "st-panel overflow-hidden rounded-xl transition-[border-color] duration-200",
                      isExpanded && "border-emerald-500/35",
                    )}
                  >
                    <div className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                            {mod.name}
                          </span>
                          <Badge tone={isActive ? "emerald" : "cyan"}>
                            {isActive ? "Operational" : `Phase ${mod.target_phase}`}
                          </Badge>
                        </div>
                        <p className="mt-0.5 truncate font-mono text-[11px] text-slate-500">
                          {mod.route_prefix}
                        </p>
                      </div>

                      <div className="flex shrink-0 items-center gap-2 self-start sm:self-center">
                        <button
                          type="button"
                          aria-expanded={isExpanded}
                          aria-label="Toggle module details"
                          onClick={() =>
                            setExpandedModuleId((prev) => (prev === mod.id ? null : mod.id))
                          }
                          className="rounded-md border border-slate-800 bg-[#06090f] p-1.5 text-slate-400 transition hover:border-cyan-400/40 hover:text-cyan-300"
                        >
                          <ChevronDown
                            className={cn(
                              "h-3.5 w-3.5 transition-transform duration-200",
                              isExpanded && "rotate-180 text-emerald-400",
                            )}
                          />
                        </button>
                        <button
                          type="button"
                          onClick={() => onNavigateModule(targetNav)}
                          className="inline-flex items-center gap-1 rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-300 transition hover:bg-emerald-500/20"
                        >
                          <span>{isActive ? "Open" : "Spec"}</span>
                          <ArrowRight className="h-3 w-3" />
                        </button>
                      </div>
                    </div>

                    <AnimatePresence initial={false}>
                      {isExpanded ? (
                        <motion.div
                          initial={prefersReduced ? { opacity: 1 } : { height: 0, opacity: 0 }}
                          animate={prefersReduced ? { opacity: 1 } : { height: "auto", opacity: 1 }}
                          exit={prefersReduced ? { opacity: 0 } : { height: 0, opacity: 0 }}
                          transition={
                            prefersReduced
                              ? { duration: 0 }
                              : { type: "spring", stiffness: 280, damping: 30 }
                          }
                          className="overflow-hidden border-t border-slate-800/80 bg-[#06090f]/75"
                        >
                          <p className="px-4 py-3 text-xs leading-relaxed text-slate-300">
                            {mod.summary}
                          </p>
                        </motion.div>
                      ) : null}
                    </AnimatePresence>
                  </div>
                );
              })}
            </div>
          </div>
        </section>
      </ScrollReveal>
    </div>
  );
}
