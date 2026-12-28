import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  BarChart3,
  Brain,
  Calendar,
  CheckCircle2,
  ChevronDown,
  Database,
  Download,
  Eye,
  EyeOff,
  FileText,
  History,
  Layers,
  Lock,
  Radar,
  RotateCcw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  TrendingUp,
  Users,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { InvestigationTimeline } from "../../components/investigation/InvestigationTimeline";
import { AnimatedCounter, ScrollReveal, TextReveal } from "../../components/ui/AnimatedText";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";
import { EmptyState } from "../../components/ui/EmptyState";
import { SkeletonCard } from "../../components/ui/MotionPrimitives";
import { StatusBanner } from "../../components/ui/StatusBanner";
import { activityApi, authApi, dashboardApi, reportsApi, systemApi } from "../../lib/api";
import { cn } from "../../lib/cn";
import { downloadBlobFile } from "../../lib/csv";
import type {
  DashboardWidgetId,
  DashboardWidgetPreference,
  RoleName,
  UserPreferencesResponse,
  UserSummary,
  WorkspaceSummary,
} from "../../types/auth";
import type {
  ActivityCategory,
  DashboardOverviewResponse,
  RecentRecordItem,
} from "../../types/intelligence";
import type { NavSectionId } from "../../types/navigation";
import type {
  ArchitectureStatusResponse,
  HealthResponse,
  ReadinessResponse,
  SystemHealthMetricsResponse,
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
  preferences?: UserPreferencesResponse | null;
  onPreferencesUpdated?: (prefs: UserPreferencesResponse) => void;
  onRetry: () => void;
  onNavigateModule: (sectionId: NavSectionId) => void;
  onPivotThreatLookup?: (query: string) => void;
  onOpenRecord?: (
    module: ActivityCategory,
    recordId: string,
    meta?: { title?: string; subtitle?: string; verdict?: string },
  ) => void;
}

type OverviewTab = "analytics" | "timeline" | "architecture";

const DEFAULT_WIDGETS: DashboardWidgetPreference[] = [
  { id: "kpi_strip", label: "Security Telemetry KPIs", enabled: true },
  { id: "activity_trends", label: "Activity Trends & Severity", enabled: true },
  { id: "engagement_distribution", label: "Engagement & Event Distribution", enabled: true },
  { id: "verdict_launchpad", label: "Verdict Breakdown & Quick Triage", enabled: true },
  { id: "recent_activity", label: "Recent Incidents & IOCs", enabled: true },
  { id: "recent_records", label: "Recently Accessed Records", enabled: true },
];

const DIST_COLORS = ["#10b981", "#f59e0b", "#38bdf8", "#f43f5e", "#a855f7", "#fb923c"];

function formatUptime(seconds: number): string {
  if (seconds < 60) {
    return `${seconds}s`;
  }
  const mins = Math.floor(seconds / 60);
  if (mins < 60) {
    return `${mins}m ${seconds % 60}s`;
  }
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) {
    return `${hrs}h ${mins % 60}m`;
  }
  const days = Math.floor(hrs / 24);
  return `${days}d ${hrs % 24}h`;
}

export function OverviewWorkspace({
  user,
  activeWorkspace,
  activeRole,
  health,
  readiness,
  architecture,
  isLoading,
  error,
  preferences,
  onPreferencesUpdated,
  onRetry,
  onNavigateModule,
  onPivotThreatLookup,
  onOpenRecord,
}: OverviewWorkspaceProps) {
  const prefersReduced = useReducedMotion();
  const [overview, setOverview] = useState<DashboardOverviewResponse | null>(null);
  const [overviewLoading, setOverviewLoading] = useState(true);
  const [overviewError, setOverviewError] = useState<string | null>(null);
  const [trendDays, setTrendDays] = useState<7 | 14 | 30 | 90>(
    preferences?.default_dashboard_days ?? 14,
  );
  const [customDateFrom, setCustomDateFrom] = useState("");
  const [customDateTo, setCustomDateTo] = useState("");
  const [showCustomDates, setShowCustomDates] = useState(false);

  const [liveSync, setLiveSync] = useState(preferences?.live_telemetry_enabled ?? true);
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(null);
  const [exportingPdf, setExportingPdf] = useState(false);
  const [exportingAnalytics, setExportingAnalytics] = useState<"csv" | "pdf" | null>(null);
  const [activeTab, setActiveTab] = useState<OverviewTab>("analytics");
  const [expandedModuleId, setExpandedModuleId] = useState<string | null>(null);

  const [customizeOpen, setCustomizeOpen] = useState(false);
  const [widgets, setWidgets] = useState<DashboardWidgetPreference[]>(
    preferences?.dashboard_widgets?.length ? preferences.dashboard_widgets : DEFAULT_WIDGETS,
  );
  const [savingWidgets, setSavingWidgets] = useState(false);

  const [recentRecords, setRecentRecords] = useState<RecentRecordItem[]>([]);
  const [healthMetrics, setHealthMetrics] = useState<SystemHealthMetricsResponse | null>(null);
  const [loadingHealthMetrics, setLoadingHealthMetrics] = useState(false);

  useEffect(() => {
    if (preferences) {
      setTrendDays(preferences.default_dashboard_days);
      setLiveSync(preferences.live_telemetry_enabled);
      if (preferences.dashboard_widgets?.length) {
        setWidgets(preferences.dashboard_widgets);
      }
    }
  }, [preferences]);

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

  const loadOverview = useCallback(
    async (opts?: { days?: 7 | 14 | 30 | 90; dateFrom?: string; dateTo?: string }) => {
      setOverviewLoading(true);
      setOverviewError(null);
      try {
        const useDays = opts?.days ?? trendDays;
        const useFrom = opts?.dateFrom !== undefined ? opts.dateFrom : customDateFrom;
        const useTo = opts?.dateTo !== undefined ? opts.dateTo : customDateTo;
        const data = await dashboardApi.getOverview({
          days: useDays,
          dateFrom: useFrom || undefined,
          dateTo: useTo || undefined,
        });
        setOverview(data);
        setLastSyncedAt(
          new Date().toLocaleTimeString([], {
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
          }),
        );
      } catch (err) {
        setOverviewError(
          err instanceof Error ? err.message : "Failed to load workspace dashboard telemetry.",
        );
      } finally {
        setOverviewLoading(false);
      }
    },
    [customDateFrom, customDateTo, trendDays],
  );

  const loadRecentRecords = useCallback(async () => {
    try {
      const res = await activityApi.listRecentRecords(8);
      setRecentRecords(res?.items ?? []);
    } catch {
      setRecentRecords([]);
    }
  }, []);

  const loadHealthMetrics = useCallback(async () => {
    setLoadingHealthMetrics(true);
    try {
      const data = await systemApi.getHealthMetrics();
      setHealthMetrics(data);
    } catch {
      setHealthMetrics(null);
    } finally {
      setLoadingHealthMetrics(false);
    }
  }, []);

  useEffect(() => {
    void loadOverview();
    void loadRecentRecords();
  }, [loadOverview, loadRecentRecords, activeWorkspace.id]);

  useEffect(() => {
    if (activeTab === "architecture") {
      void loadHealthMetrics();
    }
  }, [activeTab, loadHealthMetrics]);

  useEffect(() => {
    if (!liveSync) {
      return;
    }
    const timer = window.setInterval(() => {
      if (typeof document !== "undefined" && document.visibilityState === "visible") {
        void loadOverview();
      }
    }, 30000);
    return () => window.clearInterval(timer);
  }, [liveSync, loadOverview]);

  async function persistWidgets(nextWidgets: DashboardWidgetPreference[]) {
    setWidgets(nextWidgets);
    setSavingWidgets(true);
    try {
      const updated = await authApi.updatePreferences({ dashboard_widgets: nextWidgets });
      onPreferencesUpdated?.(updated);
    } catch {
      // Keep local layout even if offline/mocked
    } finally {
      setSavingWidgets(false);
    }
  }

  function handleToggleWidget(id: DashboardWidgetId) {
    const next = widgets.map((w) => (w.id === id ? { ...w, enabled: !w.enabled } : w));
    void persistWidgets(next);
  }

  function handleMoveWidget(index: number, direction: -1 | 1) {
    const target = index + direction;
    if (target < 0 || target >= widgets.length) {
      return;
    }
    const next = [...widgets];
    const [moved] = next.splice(index, 1);
    next.splice(target, 0, moved);
    void persistWidgets(next);
  }

  function handleResetWidgets() {
    void persistWidgets(DEFAULT_WIDGETS);
  }

  async function handleExportAnalytics(format: "csv" | "pdf") {
    setExportingAnalytics(format);
    try {
      const blob = await dashboardApi.exportAnalytics(format, {
        days: trendDays,
        dateFrom: customDateFrom || undefined,
        dateTo: customDateTo || undefined,
      });
      downloadBlobFile(blob, `shadowtrace-analytics-report.${format}`);
    } catch (err) {
      setOverviewError(err instanceof Error ? err.message : "Analytics export failed.");
    } finally {
      setExportingAnalytics(null);
    }
  }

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

  const distributionData = useMemo(() => {
    if (overview?.event_distribution && overview.event_distribution.length > 0) {
      return overview.event_distribution;
    }
    if (!overview?.module_counts) {
      return [];
    }
    return [
      { category: "url", label: "URL Scans", count: overview.module_counts.url_scans },
      { category: "file", label: "File Scans", count: overview.module_counts.file_scans },
      { category: "email", label: "Email Scans", count: overview.module_counts.email_scans },
      {
        category: "login_anomalies",
        label: "Login Anomalies",
        count: overview.module_counts.anomalous_logins,
      },
      { category: "ioc", label: "Active IOCs", count: overview.module_counts.total_iocs },
      {
        category: "incident",
        label: "Open Incidents",
        count: overview.module_counts.open_incidents,
      },
    ];
  }, [overview]);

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

  const engagement = overview?.engagement_metrics;

  const renderWidget = (widgetId: DashboardWidgetId) => {
    if (widgetId === "kpi_strip") {
      return (
        <section
          key="kpi_strip"
          className="st-panel grid grid-cols-1 divide-y divide-slate-800/80 overflow-hidden rounded-xl sm:grid-cols-2 sm:divide-x sm:divide-y-0 lg:grid-cols-4"
        >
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
      );
    }

    if (widgetId === "activity_trends") {
      if (overviewLoading && !overview) {
        return (
          <div key="activity_trends" className="grid gap-6 lg:grid-cols-12">
            <SkeletonCard rows={5} className="lg:col-span-8" />
            <SkeletonCard rows={5} className="lg:col-span-4" />
          </div>
        );
      }
      if (!overview) {
        return null;
      }
      return (
        <div key="activity_trends" className="grid gap-6 lg:grid-cols-12">
          <Card className="min-w-0 lg:col-span-8" glow="emerald" accentTop="emerald">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                  {customDateFrom || customDateTo
                    ? `Activity Trend (${overview.window_start ?? customDateFrom} to ${overview.window_end ?? customDateTo})`
                    : `${trendDays}-Day Threat & Scan Activity`}
                </h3>
                <p className="text-[11px] text-slate-500">
                  Multi-pipeline telemetry across URLs, emails, static binaries, and auth logs
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                <div
                  role="group"
                  aria-label="Activity trend window"
                  className="inline-flex rounded-lg border border-slate-800 bg-[#05070b] p-0.5"
                >
                  {([7, 14, 30, 90] as const).map((daysOption) => (
                    <button
                      key={daysOption}
                      type="button"
                      onClick={() => {
                        setCustomDateFrom("");
                        setCustomDateTo("");
                        setTrendDays(daysOption);
                      }}
                      className={cn(
                        "rounded-md px-2 py-0.5 text-[10px] font-semibold transition",
                        !customDateFrom && !customDateTo && trendDays === daysOption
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
                  onClick={() => setShowCustomDates((prev) => !prev)}
                  className={cn(
                    "inline-flex items-center gap-1 rounded-lg border px-2 py-0.5 text-[10px] transition",
                    showCustomDates || customDateFrom || customDateTo
                      ? "border-cyan-500/35 bg-cyan-500/10 text-cyan-300"
                      : "border-slate-800 bg-[#05070b] text-slate-400 hover:text-slate-200",
                  )}
                >
                  <Calendar className="h-3 w-3" />
                  <span>Range</span>
                </button>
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

            {showCustomDates ? (
              <div className="mt-3 flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-[#070a10] p-2.5 text-xs">
                <label className="flex items-center gap-1.5 text-[11px] text-slate-400">
                  <span>From</span>
                  <input
                    type="date"
                    aria-label="Analytics start date"
                    value={customDateFrom}
                    onChange={(e) => setCustomDateFrom(e.target.value)}
                    className="rounded border border-slate-800 bg-[#05070b] px-2 py-1 font-mono text-[11px] text-slate-200"
                  />
                </label>
                <label className="flex items-center gap-1.5 text-[11px] text-slate-400">
                  <span>To</span>
                  <input
                    type="date"
                    aria-label="Analytics end date"
                    value={customDateTo}
                    onChange={(e) => setCustomDateTo(e.target.value)}
                    className="rounded border border-slate-800 bg-[#05070b] px-2 py-1 font-mono text-[11px] text-slate-200"
                  />
                </label>
                <button
                  type="button"
                  onClick={() => void loadOverview()}
                  className="rounded-md bg-emerald-500 px-2.5 py-1 text-[11px] font-semibold text-slate-950 hover:bg-emerald-400"
                >
                  Apply
                </button>
                {customDateFrom || customDateTo ? (
                  <button
                    type="button"
                    onClick={() => {
                      setCustomDateFrom("");
                      setCustomDateTo("");
                      void loadOverview({ dateFrom: "", dateTo: "" });
                    }}
                    className="text-[11px] text-slate-400 hover:text-slate-200"
                  >
                    Clear
                  </button>
                ) : null}
              </div>
            ) : null}

            <div className="mt-4 h-[220px] w-full min-w-0">
              <ResponsiveContainer
                width="100%"
                height={220}
                initialDimension={{ width: 560, height: 220 }}
              >
                <AreaChart data={overview.activity_trend}>
                  <defs>
                    <linearGradient id="ovUrlGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#10b981" stopOpacity={0.28} />
                      <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="ovEmailGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.25} />
                      <stop offset="95%" stopColor="#38bdf8" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="ovFileGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#fb923c" stopOpacity={0.25} />
                      <stop offset="95%" stopColor="#fb923c" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="ovLoginGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.28} />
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
                      backgroundColor: "#0b0e15",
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
                    animationDuration={380}
                    fill="url(#ovUrlGrad)"
                  />
                  <Area
                    type="monotone"
                    dataKey="email"
                    name="Emails"
                    stroke="#38bdf8"
                    strokeWidth={2}
                    animationDuration={380}
                    fill="url(#ovEmailGrad)"
                  />
                  <Area
                    type="monotone"
                    dataKey="file"
                    name="Files"
                    stroke="#fb923c"
                    strokeWidth={2}
                    animationDuration={380}
                    fill="url(#ovFileGrad)"
                  />
                  <Area
                    type="monotone"
                    dataKey="login_anomalies"
                    name="Login Anomalies"
                    stroke="#f43f5e"
                    strokeWidth={2}
                    animationDuration={380}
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
                      backgroundColor: "#0b0e15",
                      borderColor: "#1e293b",
                      borderRadius: "8px",
                      fontSize: "11px",
                    }}
                  />
                  <Bar
                    dataKey="count"
                    fill="#38bdf8"
                    animationDuration={380}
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
      );
    }

    if (widgetId === "engagement_distribution") {
      if (!overview) {
        return null;
      }
      const maxOpScans = Math.max(
        1,
        ...(engagement?.scans_per_operator.map((op) => op.scan_count) ?? [1]),
      );
      return (
        <ScrollReveal key="engagement_distribution">
          <div className="grid gap-6 lg:grid-cols-12">
            <Card className="min-w-0 lg:col-span-6" glow="emerald">
              <div className="flex items-center justify-between border-b border-slate-800/75 pb-3">
                <div className="flex items-center gap-2">
                  <BarChart3 className="h-4 w-4 text-emerald-400" />
                  <div>
                    <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                      Event Distribution by Pipeline
                    </h3>
                    <p className="text-[11px] text-slate-500">
                      Real event breakdown in the active analytics window
                    </p>
                  </div>
                </div>
                <Badge tone="neutral">
                  {distributionData.reduce((acc, item) => acc + item.count, 0)} total
                </Badge>
              </div>

              <div className="mt-4 h-[190px] w-full min-w-0">
                <ResponsiveContainer
                  width="100%"
                  height={190}
                  initialDimension={{ width: 420, height: 190 }}
                >
                  <BarChart data={distributionData} layout="vertical" margin={{ left: 10, right: 16 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#182232" horizontal={false} />
                    <XAxis type="number" stroke="#64748b" fontSize={10} allowDecimals={false} />
                    <YAxis
                      type="category"
                      dataKey="label"
                      stroke="#94a3b8"
                      fontSize={10}
                      width={96}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0b0e15",
                        borderColor: "#1e293b",
                        borderRadius: "8px",
                        fontSize: "11px",
                      }}
                    />
                    <Bar dataKey="count" name="Events" radius={[0, 4, 4, 0]} animationDuration={360}>
                      {distributionData.map((entry, idx) => (
                        <Cell key={entry.category} fill={DIST_COLORS[idx % DIST_COLORS.length]} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Card>

            <Card className="min-w-0 lg:col-span-6" glow="cyan">
              <div className="flex items-center justify-between border-b border-slate-800/75 pb-3">
                <div className="flex items-center gap-2">
                  <Users className="h-4 w-4 text-cyan-400" />
                  <div>
                    <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                      Operator Engagement & Resolution Metrics
                    </h3>
                    <p className="text-[11px] text-slate-500">
                      Period velocity, risk posture, and analyst contribution
                    </p>
                  </div>
                </div>
                {engagement ? (
                  <Badge
                    tone={
                      engagement.activity_delta_pct > 0
                        ? "emerald"
                        : engagement.activity_delta_pct < 0
                          ? "orange"
                          : "neutral"
                    }
                  >
                    <TrendingUp className="h-3 w-3" />
                    <span>
                      {engagement.activity_delta_pct >= 0 ? "+" : ""}
                      {engagement.activity_delta_pct}% vs prior
                    </span>
                  </Badge>
                ) : null}
              </div>

              <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="rounded-lg border border-slate-800/80 bg-[#070a10] p-3">
                  <p className="font-mono text-[10px] uppercase text-slate-500">Window Scans</p>
                  <p className="mt-1 font-[var(--font-display)] text-lg font-bold text-slate-100">
                    {engagement?.total_scans_in_window ?? totalInspected}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800/80 bg-[#070a10] p-3">
                  <p className="font-mono text-[10px] uppercase text-slate-500">Active Ops</p>
                  <p className="mt-1 font-[var(--font-display)] text-lg font-bold text-cyan-300">
                    {engagement
                      ? `${engagement.active_operators_in_window}/${engagement.total_workspace_members}`
                      : "1/1"}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800/80 bg-[#070a10] p-3">
                  <p className="font-mono text-[10px] uppercase text-slate-500">Avg Risk</p>
                  <p className="mt-1 font-[var(--font-display)] text-lg font-bold text-orange-300">
                    {engagement?.avg_risk_score ?? 0}
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800/80 bg-[#070a10] p-3">
                  <p className="font-mono text-[10px] uppercase text-slate-500">Resolution</p>
                  <p className="mt-1 font-[var(--font-display)] text-lg font-bold text-emerald-300">
                    {engagement?.resolution_rate_pct ?? 100}%
                  </p>
                </div>
              </div>

              <div className="mt-4 space-y-2">
                <p className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                  Top Contributors (Active Window)
                </p>
                {!engagement || engagement.scans_per_operator.length === 0 ? (
                  <p className="text-xs text-slate-400">
                    No operator-attributed scans recorded in this date range yet.
                  </p>
                ) : (
                  engagement.scans_per_operator.slice(0, 4).map((op) => (
                    <div key={op.user_id} className="space-y-1 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate font-medium text-slate-200">
                          {op.full_name}{" "}
                          <span className="font-mono text-[10px] text-slate-500">({op.email})</span>
                        </span>
                        <span className="shrink-0 font-mono text-[11px] text-emerald-300">
                          {op.scan_count} scan{op.scan_count === 1 ? "" : "s"}
                        </span>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800/80">
                        <div
                          className="h-full rounded-full bg-emerald-400"
                          style={{ width: `${Math.max(8, (op.scan_count / maxOpScans) * 100)}%` }}
                        />
                      </div>
                    </div>
                  ))
                )}
              </div>
            </Card>
          </div>
        </ScrollReveal>
      );
    }

    if (widgetId === "verdict_launchpad") {
      if (!overview) {
        return null;
      }
      return (
        <div
          key="verdict_launchpad"
          className="st-panel grid gap-5 rounded-xl p-5 lg:grid-cols-12 lg:items-center"
        >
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
                <span className="text-cyan-300">Flagged Rate: {flaggedRate}%</span>
                <span className="text-slate-400">Auth Anomaly: {anomalyRate}%</span>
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
      );
    }

    if (widgetId === "recent_activity") {
      if (!overview || (overview.recent_incidents.length === 0 && overview.recent_iocs.length === 0)) {
        return null;
      }
      return (
        <ScrollReveal key="recent_activity">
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
                <p className="mt-3 text-xs text-slate-400">No active incidents recorded yet.</p>
              ) : (
                <div className="mt-2 divide-y divide-slate-800/60">
                  {overview.recent_incidents.map((inc) => (
                    <button
                      key={inc.id}
                      type="button"
                      onClick={() => {
                        if (onOpenRecord) {
                          onOpenRecord("incident", inc.id, {
                            title: inc.title,
                            verdict: inc.severity,
                          });
                        } else {
                          onNavigateModule("incident-reports");
                        }
                      }}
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
                          inc.severity === "critical" || inc.severity === "high" ? "red" : "orange"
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
                <p className="mt-3 text-xs text-slate-400">No threat indicators recorded yet.</p>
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
      );
    }

    if (widgetId === "recent_records") {
      return (
        <div key="recent_records" className="st-panel rounded-xl p-5">
          <div className="flex items-center justify-between border-b border-slate-800/75 pb-3">
            <div className="flex items-center gap-2">
              <History className="h-4 w-4 text-emerald-400" />
              <div>
                <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                  Recently Accessed Records
                </h3>
                <p className="text-[11px] text-slate-500">
                  Quickly resume inspections you recently opened in this workspace
                </p>
              </div>
            </div>
            {recentRecords.length > 0 ? (
              <button
                type="button"
                onClick={() => {
                  void activityApi.clearRecentRecords().then(() => setRecentRecords([]));
                }}
                className="text-[11px] text-slate-400 hover:text-slate-200"
              >
                Clear
              </button>
            ) : null}
          </div>

          {recentRecords.length === 0 ? (
            <p className="mt-3 text-xs text-slate-400">
              Inspect a URL, file, email, login batch, IOC, or incident to pin it to your recently
              accessed records.
            </p>
          ) : (
            <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
              {recentRecords.map((rec) => (
                <button
                  key={rec.id}
                  type="button"
                  onClick={() =>
                    onOpenRecord?.(rec.entity_type, rec.entity_id, {
                      title: rec.title,
                      subtitle: rec.subtitle,
                      verdict: rec.verdict_or_severity,
                    })
                  }
                  className="rounded-lg border border-slate-800/80 bg-[#070a10] p-3 text-left text-xs transition hover:border-emerald-500/35"
                >
                  <div className="flex items-center justify-between gap-1.5">
                    <Badge tone="neutral">{rec.entity_type.toUpperCase()}</Badge>
                    <Badge
                      tone={
                        rec.verdict_or_severity === "malicious" ||
                        rec.verdict_or_severity === "critical" ||
                        rec.verdict_or_severity === "high"
                          ? "red"
                          : rec.verdict_or_severity === "suspicious" ||
                              rec.verdict_or_severity === "medium"
                            ? "orange"
                            : "emerald"
                      }
                    >
                      {rec.verdict_or_severity}
                    </Badge>
                  </div>
                  <p className="mt-2 truncate font-mono text-[11px] font-medium text-slate-100">
                    {rec.title}
                  </p>
                  <p className="mt-0.5 truncate text-[10px] text-slate-500">
                    {new Date(rec.accessed_at).toLocaleString()}
                  </p>
                </button>
              ))}
            </div>
          )}
        </div>
      );
    }

    return null;
  };

  return (
    <div className="min-w-0 space-y-7 overflow-x-hidden">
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
          onAction={() => void loadOverview()}
        />
      ) : null}

      {/* Command Masthead */}
      <section className="grid gap-6 border-b border-slate-800/80 pb-6 lg:grid-cols-12 lg:items-center">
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
            className="font-[var(--font-display)] text-2xl font-bold tracking-tight sm:text-3xl"
          />

          <p className="max-w-2xl text-xs leading-relaxed text-slate-400 sm:text-sm">
            Operator <span className="font-medium text-slate-200">{user.full_name}</span> (
            <span className="font-mono text-slate-300">{user.email}</span>) — live database scans,
            correlated IOCs, engagement telemetry, and trained ML detectors scoped to this tenant.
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
          <Card elevated accentTop="emerald" glow="emerald" className="p-4 sm:p-5">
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
                        ? "#10b981"
                        : postureScore >= 65
                          ? "#38bdf8"
                          : postureScore >= 40
                            ? "#fb923c"
                            : "#f43f5e"
                    }
                    strokeWidth="5.5"
                    strokeLinecap="round"
                    strokeDasharray={ringCircumference}
                    initial={prefersReduced ? false : { strokeDashoffset: ringCircumference }}
                    animate={{ strokeDashoffset: ringOffset }}
                    transition={{ duration: 0.75, ease: [0.22, 1, 0.36, 1] }}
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
                        .then((blob) => downloadBlobFile(blob, "shadowtrace-workspace-posture.pdf"))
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

      {/* Tab Bar + Analytics Toolbar */}
      <div className="flex flex-col gap-3 border-b border-slate-800/80 sm:flex-row sm:items-center sm:justify-between">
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
                    className="absolute right-0 bottom-0 left-0 h-0.5 rounded-full bg-emerald-400"
                  />
                ) : null}
              </button>
            );
          })}
        </div>

        {activeTab === "analytics" ? (
          <div className="flex flex-wrap items-center gap-2 pb-2 text-xs">
            <button
              type="button"
              disabled={exportingAnalytics !== null}
              onClick={() => void handleExportAnalytics("csv")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-[#080c13] px-2.5 py-1.5 text-[11px] font-medium text-slate-200 transition hover:border-emerald-500/40 hover:text-emerald-300 disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5 text-emerald-400" />
              <span>{exportingAnalytics === "csv" ? "Exporting..." : "Analytics CSV"}</span>
            </button>
            <button
              type="button"
              disabled={exportingAnalytics !== null}
              onClick={() => void handleExportAnalytics("pdf")}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-[#080c13] px-2.5 py-1.5 text-[11px] font-medium text-slate-200 transition hover:border-cyan-400/40 hover:text-cyan-300 disabled:opacity-50"
            >
              <FileText className="h-3.5 w-3.5 text-cyan-400" />
              <span>{exportingAnalytics === "pdf" ? "Exporting..." : "Analytics PDF"}</span>
            </button>
            <button
              type="button"
              onClick={() => setCustomizeOpen((prev) => !prev)}
              aria-expanded={customizeOpen}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] font-medium transition",
                customizeOpen
                  ? "border-emerald-500/45 bg-emerald-500/12 text-emerald-300"
                  : "border-slate-800 bg-[#080c13] text-slate-200 hover:border-slate-700",
              )}
            >
              <SlidersHorizontal className="h-3.5 w-3.5" />
              <span>Customize Widgets</span>
            </button>
          </div>
        ) : null}
      </div>

      {/* Customizable Widget Drawer */}
      <AnimatePresence>
        {activeTab === "analytics" && customizeOpen ? (
          <motion.div
            initial={prefersReduced ? { opacity: 1 } : { opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: "auto" }}
            exit={{ opacity: 0, height: 0 }}
            transition={{ duration: 0.2 }}
            className="overflow-hidden"
          >
            <div className="st-panel rounded-xl p-4">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
                <div>
                  <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                    Dashboard Widget Layout
                  </h3>
                  <p className="text-[11px] text-slate-400">
                    Toggle and reorder dashboard modules. Your layout is saved to your profile.
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  {savingWidgets ? (
                    <span className="font-mono text-[10px] text-emerald-300">Saving...</span>
                  ) : null}
                  <button
                    type="button"
                    onClick={handleResetWidgets}
                    className="inline-flex items-center gap-1 rounded-md border border-slate-800 bg-[#06090f] px-2.5 py-1 text-[11px] text-slate-300 hover:border-slate-700 hover:text-white"
                  >
                    <RotateCcw className="h-3 w-3" />
                    <span>Reset Default</span>
                  </button>
                </div>
              </div>

              <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {widgets.map((widget, idx) => (
                  <div
                    key={widget.id}
                    className={cn(
                      "flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs",
                      widget.enabled
                        ? "border-emerald-500/25 bg-emerald-500/5 text-slate-100"
                        : "border-slate-800 bg-[#070a10] text-slate-500",
                    )}
                  >
                    <button
                      type="button"
                      onClick={() => handleToggleWidget(widget.id)}
                      className="flex min-w-0 flex-1 items-center gap-2 text-left"
                    >
                      {widget.enabled ? (
                        <Eye className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                      ) : (
                        <EyeOff className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                      )}
                      <span className="truncate font-medium">{widget.label}</span>
                    </button>
                    <div className="flex shrink-0 items-center gap-1">
                      <button
                        type="button"
                        disabled={idx === 0}
                        aria-label={`Move ${widget.label} up`}
                        onClick={() => handleMoveWidget(idx, -1)}
                        className="rounded border border-slate-800 p-1 text-slate-400 hover:text-slate-100 disabled:opacity-30"
                      >
                        <ArrowUp className="h-3 w-3" />
                      </button>
                      <button
                        type="button"
                        disabled={idx === widgets.length - 1}
                        aria-label={`Move ${widget.label} down`}
                        onClick={() => handleMoveWidget(idx, 1)}
                        className="rounded border border-slate-800 p-1 text-slate-400 hover:text-slate-100 disabled:opacity-30"
                      >
                        <ArrowDown className="h-3 w-3" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </motion.div>
        ) : null}
      </AnimatePresence>

      {activeTab === "analytics" ? (
        <motion.div
          key="analytics"
          initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: prefersReduced ? 0 : 0.18, ease: [0.22, 1, 0.36, 1] }}
          className="space-y-6"
        >
          {widgets.filter((w) => w.enabled).length === 0 ? (
            <EmptyState
              icon={SlidersHorizontal}
              title="All dashboard widgets are hidden"
              description="Enable one or more telemetry widgets using Customize Widgets to restore your analytics workspace."
              actionLabel="Reset Default Layout"
              onAction={handleResetWidgets}
            />
          ) : (
            widgets.filter((w) => w.enabled).map((w) => renderWidget(w.id))
          )}
        </motion.div>
      ) : activeTab === "timeline" ? (
        <motion.div
          key="timeline"
          initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: prefersReduced ? 0 : 0.18, ease: [0.22, 1, 0.36, 1] }}
        >
          <InvestigationTimeline
            workspaceId={activeWorkspace.id}
            onNavigateModule={onNavigateModule}
            onOpenRecord={onOpenRecord}
          />
        </motion.div>
      ) : (
        <motion.div
          key="architecture"
          initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: prefersReduced ? 0 : 0.18, ease: [0.22, 1, 0.36, 1] }}
          className="space-y-6"
        >
          <div className="st-panel grid divide-y divide-slate-800/80 rounded-xl sm:grid-cols-2 lg:grid-cols-4 sm:divide-x sm:divide-y-0">
            <div className="p-5">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
                  API Gateway
                </span>
                <Server className="h-4 w-4 text-emerald-400" />
              </div>
              <p className="mt-2 font-[var(--font-display)] text-xl font-bold text-emerald-300">
                {health ? "Operational" : error ? "Offline" : "Probing..."}
              </p>
              <p className="mt-1 font-mono text-xs text-slate-400">
                {healthMetrics
                  ? `Uptime ${formatUptime(healthMetrics.telemetry.uptime_seconds)} · ${healthMetrics.telemetry.total_requests} reqs`
                  : health?.phase ?? "FastAPI + Uvicorn"}
              </p>
            </div>

            <div className="p-5">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
                  Database Probe
                </span>
                <Database className="h-4 w-4 text-cyan-400" />
              </div>
              <p className="mt-2 font-[var(--font-display)] text-xl font-bold text-cyan-300">
                {readiness?.database.status === "healthy"
                  ? "Healthy"
                  : readiness?.database.status === "unhealthy"
                    ? "Degraded"
                    : "Pending"}
              </p>
              <p className="mt-1 font-mono text-xs text-slate-400">
                {readiness?.database.driver ?? "SQLAlchemy Async"}
                {healthMetrics ? ` · ${healthMetrics.database.latency_ms}ms` : ""}
              </p>
            </div>

            <div className="p-5">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
                  API Latency & Errors
                </span>
                <Activity className="h-4 w-4 text-emerald-400" />
              </div>
              <p className="mt-2 font-[var(--font-display)] text-xl font-bold text-slate-100">
                {healthMetrics
                  ? `${healthMetrics.telemetry.latency_ms.p95}ms p95`
                  : loadingHealthMetrics
                    ? "Measuring..."
                    : "N/A"}
              </p>
              <p className="mt-1 font-mono text-xs text-slate-400">
                {healthMetrics
                  ? `p50 ${healthMetrics.telemetry.latency_ms.p50}ms · ${healthMetrics.telemetry.error_rate_pct}% errors`
                  : "Live ring-buffer metrics"}
              </p>
            </div>

            <div className="p-5">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
                  Redis Cache / Worker
                </span>
                <Layers className="h-4 w-4 text-orange-400" />
              </div>
              <p className="mt-2 font-[var(--font-display)] text-xl font-bold text-slate-100">
                {readiness?.redis.status === "healthy"
                  ? "Connected"
                  : readiness?.redis.status === "not_configured"
                    ? "Fallback Mode"
                    : readiness?.redis.status === "unhealthy"
                      ? "Unreachable"
                      : "Pending"}
              </p>
              <p className="mt-1 truncate font-mono text-xs text-slate-400">
                {healthMetrics?.worker.running
                  ? `Worker active (${healthMetrics.worker.sweeps_completed} sweeps)`
                  : readiness?.redis.detail ?? "In-memory rate limiter ready"}
              </p>
            </div>
          </div>

          {healthMetrics ? (
            <div className="st-panel rounded-xl p-5">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4 text-orange-400" />
                  <div>
                    <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                      API Error Telemetry & Diagnostics
                    </h3>
                    <p className="text-[11px] text-slate-400">
                      2xx: {healthMetrics.telemetry.status_breakdown["2xx"]} · 4xx:{" "}
                      {healthMetrics.telemetry.status_breakdown["4xx"]} · 5xx:{" "}
                      {healthMetrics.telemetry.status_breakdown["5xx"]}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => void loadHealthMetrics()}
                  className="rounded-lg border border-slate-800 bg-[#06090f] px-3 py-1.5 text-xs text-slate-200 hover:border-emerald-500/40"
                >
                  Refresh Metrics
                </button>
              </div>

              {!healthMetrics.telemetry.recent_errors_accessible ? (
                <p className="mt-3 text-xs text-slate-400">
                  Detailed API error diagnostics are restricted by RBAC to workspace{" "}
                  <code className="font-mono text-emerald-300">owner</code> and{" "}
                  <code className="font-mono text-cyan-300">admin</code> roles.
                </p>
              ) : healthMetrics.telemetry.recent_errors.length === 0 ? (
                <p className="mt-3 text-xs text-emerald-300">
                  No 4xx/5xx API errors recorded since server startup.
                </p>
              ) : (
                <div className="st-table-scroll mt-3">
                  <table className="w-full text-left text-xs">
                    <thead className="st-sticky-thead border-b border-slate-800 text-[11px] uppercase text-slate-500">
                      <tr>
                        <th className="py-2 pr-3">Timestamp</th>
                        <th className="py-2 pr-3">Method & Path</th>
                        <th className="py-2 pr-3">Status</th>
                        <th className="py-2 pr-3">Latency</th>
                        <th className="py-2">Request ID</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {healthMetrics.telemetry.recent_errors.slice(0, 15).map((errItem, idx) => (
                        <tr key={`${errItem.request_id ?? idx}-${errItem.timestamp}`}>
                          <td className="py-2 pr-3 font-mono text-[11px] text-slate-400">
                            {new Date(errItem.timestamp).toLocaleTimeString()}
                          </td>
                          <td className="py-2 pr-3 font-mono text-[11px] text-slate-200">
                            {errItem.method} {errItem.path}
                          </td>
                          <td className="py-2 pr-3">
                            <Badge tone={errItem.status_code >= 500 ? "red" : "orange"}>
                              HTTP {errItem.status_code}
                            </Badge>
                          </td>
                          <td className="py-2 pr-3 font-mono text-[11px] text-slate-400">
                            {errItem.latency_ms}ms
                          </td>
                          <td className="py-2 font-mono text-[10px] text-slate-500">
                            {errItem.request_id ?? "—"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          ) : null}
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
                          transition={{ duration: prefersReduced ? 0 : 0.2 }}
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
