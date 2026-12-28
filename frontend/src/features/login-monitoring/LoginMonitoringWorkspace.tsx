import { motion, useReducedMotion } from "framer-motion";
import {
  Activity,
  AlertTriangle,
  Bookmark,
  BookmarkCheck,
  Bot,
  Download,
  Search,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { TextReveal } from "../../components/ui/AnimatedText";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";
import { SkeletonTable } from "../../components/ui/MotionPrimitives";
import { StatusBanner } from "../../components/ui/StatusBanner";
import { ApiClientError, activityApi, loginAnalyzerApi } from "../../lib/api";
import { cn } from "../../lib/cn";
import { useEvidenceVault } from "../../lib/investigationStore";
import type {
  LoginBatchSummary,
  LoginEventResult,
  LoginLogAnalyzeResponse,
} from "../../types/analyses";
import type { RoleName } from "../../types/auth";
import type { RecordFocusTarget } from "../../types/intelligence";

interface LoginMonitoringWorkspaceProps {
  activeRole: RoleName;
  workspaceId?: string;
  focusRecord?: RecordFocusTarget | null;
  onAskAi?: (batchId: string) => void;
  onLookupIp?: (ip: string) => void;
}

function safeCsvCell(value: string | number | null | undefined): string {
  const raw = value === null || value === undefined ? "" : String(value);
  const neutralized = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

const SAMPLE_ANOMALOUS_CSV = `timestamp,username,source_ip,country_code,city,user_agent,status,failure_reason
2026-12-05T09:02:11Z,alice.morgan@acme.sec,203.0.113.14,US,New York,Mozilla/5.0 Chrome/130,success,
2026-12-05T09:15:40Z,bob.chen@acme.sec,203.0.113.22,US,San Francisco,Mozilla/5.0 Firefox/131,success,
2026-12-05T02:14:01Z,alice.morgan@acme.sec,185.220.101.45,RU,Moscow,python-requests/2.32,failed,invalid_password
2026-12-05T02:14:22Z,alice.morgan@acme.sec,185.220.101.45,RU,Moscow,python-requests/2.32,failed,invalid_password
2026-12-05T02:14:48Z,alice.morgan@acme.sec,185.220.101.45,RU,Moscow,python-requests/2.32,failed,invalid_password
2026-12-05T02:15:10Z,alice.morgan@acme.sec,185.220.101.45,RU,Moscow,python-requests/2.32,failed,invalid_password
2026-12-05T02:15:35Z,alice.morgan@acme.sec,185.220.101.45,RU,Moscow,python-requests/2.32,failed,invalid_password
2026-12-05T02:16:04Z,alice.morgan@acme.sec,185.220.101.45,RU,Moscow,python-requests/2.32,success,
2026-12-05T03:05:11Z,bob.chen@acme.sec,91.132.147.88,DE,Frankfurt,curl/8.7.1,failed,invalid_password
2026-12-05T03:05:25Z,carol.diaz@acme.sec,91.132.147.88,DE,Frankfurt,curl/8.7.1,failed,invalid_password
2026-12-05T03:05:40Z,david.kim@acme.sec,91.132.147.88,DE,Frankfurt,curl/8.7.1,failed,invalid_password
2026-12-05T03:05:59Z,eve.patel@acme.sec,91.132.147.88,DE,Frankfurt,curl/8.7.1,failed,invalid_password
2026-12-05T09:20:00Z,alice.morgan@acme.sec,45.155.205.90,JP,Tokyo,Mozilla/5.0 Linux,success,`;

const SAMPLE_BASELINE_CSV = `timestamp,username,source_ip,country_code,city,user_agent,status,failure_reason
2026-12-05T09:05:00Z,alice.morgan@acme.sec,203.0.113.14,US,New York,Mozilla/5.0 Chrome/130,success,
2026-12-05T10:15:33Z,carol.diaz@acme.sec,198.51.100.18,GB,London,Mozilla/5.0 Safari/17,success,
2026-12-05T13:20:45Z,bob.chen@acme.sec,203.0.113.22,US,San Francisco,Mozilla/5.0 Firefox/131,success,
2026-12-05T16:10:19Z,alice.morgan@acme.sec,203.0.113.14,US,New York,Mozilla/5.0 Chrome/130,success,`;

export function LoginMonitoringWorkspace({
  activeRole,
  workspaceId = "",
  focusRecord,
  onAskAi,
  onLookupIp,
}: LoginMonitoringWorkspaceProps) {
  const prefersReduced = useReducedMotion();
  const { bookmarkEvidence, isBookmarked } = useEvidenceVault(workspaceId);
  const csvInputRef = useRef<HTMLInputElement | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [batchResult, setBatchResult] = useState<LoginLogAnalyzeResponse | null>(null);
  const [batches, setBatches] = useState<LoginBatchSummary[]>([]);
  const [loadingBatches, setLoadingBatches] = useState(true);
  const [anomalousOnly, setAnomalousOnly] = useState(false);
  const [userFilter, setUserFilter] = useState("");

  const [explorerEvents, setExplorerEvents] = useState<LoginEventResult[]>([]);
  const [explorerUser, setExplorerUser] = useState("");
  const [explorerAnomOnly, setExplorerAnomOnly] = useState(true);
  const [explorerPage, setExplorerPage] = useState(1);
  const [explorerTotalPages, setExplorerTotalPages] = useState(0);
  const [loadingExplorer, setLoadingExplorer] = useState(true);

  const canAnalyze = activeRole !== "viewer";

  const loadBatches = useCallback(async () => {
    setLoadingBatches(true);
    try {
      const data = await loginAnalyzerApi.getBatches(15);
      setBatches(data?.batches ?? []);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load login batches.");
    } finally {
      setLoadingBatches(false);
    }
  }, []);

  const loadExplorerEvents = useCallback(async () => {
    setLoadingExplorer(true);
    try {
      const data = await loginAnalyzerApi.getEvents({
        page: explorerPage,
        pageSize: 10,
        anomalousOnly: explorerAnomOnly,
        username: explorerUser,
      });
      setExplorerEvents(data?.items ?? []);
      setExplorerTotalPages(data?.pagination?.total_pages ?? 0);
    } catch {
      setExplorerEvents([]);
    } finally {
      setLoadingExplorer(false);
    }
  }, [explorerAnomOnly, explorerPage, explorerUser]);

  useEffect(() => {
    void loadBatches();
  }, [loadBatches]);

  useEffect(() => {
    void loadExplorerEvents();
  }, [loadExplorerEvents]);

  async function handleAnalyzeCsv(file: File) {
    if (!canAnalyze) {
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      const res = await loginAnalyzerApi.analyzeCsv(file);
      setBatchResult(res);
      await Promise.all([loadBatches(), loadExplorerEvents()]);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Login CSV analysis failed.");
    } finally {
      setSubmitting(false);
    }
  }

  function handleExportBatchCsv() {
    if (!batchResult) {
      return;
    }
    const header = [
      "timestamp",
      "username",
      "source_ip",
      "country_code",
      "city",
      "status",
      "anomaly_score",
      "is_anomalous",
      "reasons",
    ].join(",");
    const rows = filteredEvents.map((ev) =>
      [
        safeCsvCell(ev.event_timestamp),
        safeCsvCell(ev.username),
        safeCsvCell(ev.source_ip),
        safeCsvCell(ev.country_code),
        safeCsvCell(ev.city),
        safeCsvCell(ev.status),
        safeCsvCell(ev.anomaly_score.toFixed(4)),
        safeCsvCell(ev.is_anomalous ? "true" : "false"),
        safeCsvCell(ev.anomaly_reasons.join("; ")),
      ].join(","),
    );
    const blob = new Blob([[header, ...rows].join("\n")], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `shadowtrace-login-batch-${batchResult.batch.import_batch_id.slice(0, 8)}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  const handleOpenBatch = useCallback(async (batchId: string) => {
    setError(null);
    try {
      const detail = await loginAnalyzerApi.getBatchDetail(batchId);
      setBatchResult(detail);
      void activityApi
        .recordRecentAccess({
          entity_type: "login",
          entity_id: detail.batch.import_batch_id,
          title: `Auth Batch ${detail.batch.import_batch_id.slice(0, 8)}`,
          subtitle: `${detail.batch.anomalous_events}/${detail.batch.total_events} anomalous`,
          verdict_or_severity: detail.batch.anomalous_events > 0 ? "anomalous" : "baseline",
        })
        .catch(() => {});
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load batch details.");
    }
  }, []);

  useEffect(() => {
    if (focusRecord?.id) {
      void handleOpenBatch(focusRecord.id);
    }
  }, [focusRecord, handleOpenBatch]);

  const filteredEvents = useMemo(() => {
    if (!batchResult) {
      return [];
    }
    const q = userFilter.trim().toLowerCase();
    return batchResult.events.filter((ev) => {
      if (anomalousOnly && !ev.is_anomalous) {
        return false;
      }
      if (q && !ev.username.toLowerCase().includes(q) && !ev.source_ip.includes(q)) {
        return false;
      }
      return true;
    });
  }, [batchResult, anomalousOnly, userFilter]);

  const hourlyChartData = useMemo(() => {
    if (!batchResult) {
      return [];
    }
    const buckets = new Map<number, { hour: string; normal: number; anomalous: number }>();
    for (let h = 0; h < 24; h++) {
      buckets.set(h, { hour: `${String(h).padStart(2, "0")}:00`, normal: 0, anomalous: 0 });
    }
    for (const ev of batchResult.events) {
      const dt = new Date(ev.event_timestamp);
      const hr = Number.isNaN(dt.getTime()) ? 0 : dt.getUTCHours();
      const row = buckets.get(hr)!;
      if (ev.is_anomalous) {
        row.anomalous += 1;
      } else {
        row.normal += 1;
      }
    }
    return Array.from(buckets.values()).filter((b) => b.normal > 0 || b.anomalous > 0);
  }, [batchResult]);

  return (
    <div className="space-y-8">
      {/* Open Header & Asymmetric Ingestion Bar */}
      <section className="space-y-6 border-b border-slate-800/80 pb-7">
        <div className="space-y-2">
          <div className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.18em] text-lime-300">
            <span className="h-1.5 w-1.5 rounded-full bg-lime-400" />
            <span>Isolation Forest + Behavioral Burst Features</span>
          </div>
          <TextReveal
            as="h2"
            text="Login Anomaly Detection"
            accent="emerald-lime"
            variant="slide-right"
            className="font-[var(--font-display)] text-2xl font-bold tracking-tight sm:text-3xl"
          />
          <p className="max-w-2xl text-xs leading-relaxed text-slate-400">
            Validates exported authentication CSV logs and scores brute-force bursts, credential
            stuffing, off-hours access, and impossible travel using scikit-learn Isolation Forest.
          </p>
        </div>

        <div className="grid gap-6 lg:grid-cols-12">
          <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-700/80 bg-[#070b12] p-6 text-center lg:col-span-8">
            <Activity className="h-7 w-7 text-lime-400" />
            <p className="mt-2 font-[var(--font-display)] text-sm font-semibold text-slate-100">
              {submitting ? "Scoring authentication batch..." : "Upload Authentication Log CSV"}
            </p>
            <p className="mt-1 font-mono text-[11px] text-slate-400">
              Analyzes user-supplied logs only (never accesses external identity providers).
            </p>

            <input
              ref={csvInputRef}
              id="login-csv-input"
              type="file"
              accept=".csv,.txt"
              disabled={!canAnalyze || submitting}
              onChange={(e) => {
                const chosen = e.target.files?.[0];
                if (chosen) {
                  void handleAnalyzeCsv(chosen);
                }
                e.target.value = "";
              }}
              className="hidden"
            />

            <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
              <button
                type="button"
                disabled={!canAnalyze || submitting}
                onClick={() => csvInputRef.current?.click()}
                className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-bold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
              >
                <Upload className="h-4 w-4" />
                <span>{submitting ? "Analyzing..." : "Upload Login CSV"}</span>
              </button>

              {canAnalyze ? (
                <>
                  <button
                    type="button"
                    disabled={submitting}
                    onClick={() =>
                      void handleAnalyzeCsv(
                        new File([SAMPLE_ANOMALOUS_CSV], "sample_login_anomalies.csv", {
                          type: "text/csv",
                        }),
                      )
                    }
                    className="rounded-lg border border-orange-500/30 bg-orange-500/8 px-3 py-2 font-mono text-[11px] text-orange-300 transition hover:border-orange-400/60"
                  >
                    Run Sample Attack CSV
                  </button>
                  <button
                    type="button"
                    disabled={submitting}
                    onClick={() =>
                      void handleAnalyzeCsv(
                        new File([SAMPLE_BASELINE_CSV], "sample_login_baseline.csv", {
                          type: "text/csv",
                        }),
                      )
                    }
                    className="rounded-lg border border-slate-800 bg-[#0b1018] px-3 py-2 font-mono text-[11px] text-emerald-300 transition hover:border-emerald-500/40"
                  >
                    Run Baseline CSV
                  </button>
                </>
              ) : (
                <span className="text-xs text-orange-300">
                  Viewer role is read-only. Analyst role required to ingest logs.
                </span>
              )}
            </div>
          </div>

          <div className="border-l-2 border-lime-400/50 pl-5 text-xs lg:col-span-4">
            <p className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
              Expected CSV Columns
            </p>
            <p className="mt-2 font-mono text-[11px] text-emerald-300">
              timestamp, username, source_ip, status
            </p>
            <p className="mt-3 text-slate-400">
              Optional enrichment:{" "}
              <span className="font-mono text-slate-200">
                country_code, city, user_agent, failure_reason
              </span>
            </p>
            <p className="mt-2.5 text-slate-400">
              Accepted status:{" "}
              <span className="font-mono text-slate-200">success, failed, mfa_challenge</span>
            </p>
          </div>
        </div>
      </section>

      {error ? (
        <StatusBanner variant="error" title="Login Log Ingestion Notice" description={error} />
      ) : null}

      {batchResult ? (
        <motion.div
          key={batchResult.batch.import_batch_id}
          initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.24, ease: [0.22, 1, 0.36, 1] }}
          className="space-y-6"
        >
            {/* 4-Cell Metric Strip */}
            <div className="st-panel grid grid-cols-1 divide-y divide-slate-800/80 rounded-xl sm:grid-cols-2 sm:divide-x sm:divide-y-0 lg:grid-cols-4">
              <div className="p-4 sm:p-5">
                <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
                  Processed Events
                </span>
                <p className="mt-2 font-[var(--font-display)] text-2xl font-extrabold text-slate-100">
                  {batchResult.batch.total_events}
                </p>
                <p className="mt-1 font-mono text-[11px] text-slate-400">
                  {batchResult.batch.unique_users} users · {batchResult.batch.unique_ips} IPs
                </p>
              </div>
              <div className="p-4 sm:p-5">
                <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
                  Flagged Anomalies
                </span>
                <p
                  className={cn(
                    "mt-2 font-[var(--font-display)] text-2xl font-extrabold",
                    batchResult.batch.anomalous_events > 0 ? "text-rose-400" : "text-emerald-400",
                  )}
                >
                  {batchResult.batch.anomalous_events}
                </p>
                <p className="mt-1 font-mono text-[11px] text-slate-400">
                  {batchResult.batch.failed_events} failed attempts
                </p>
              </div>
              <div className="p-4 sm:p-5">
                <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
                  Peak Anomaly Score
                </span>
                <p className="mt-2 font-[var(--font-display)] text-2xl font-extrabold text-orange-300">
                  {batchResult.batch.max_anomaly_score.toFixed(2)}
                </p>
                <p className="mt-1 font-mono text-[11px] text-slate-400">0.00–1.00 normalized</p>
              </div>
              <div className="p-4 sm:p-5">
                <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
                  Active ML Pipeline
                </span>
                <p className="mt-2 truncate font-mono text-sm font-semibold text-cyan-300">
                  {batchResult.batch.model_version}
                </p>
                <p className="mt-1 text-[11px] text-slate-400">IsolationForest + Sliding Burst</p>
              </div>
            </div>

            <Card elevated accentTop="lime" glow="lime">
              <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone="cyan">Batch {batchResult.batch.import_batch_id.slice(0, 8)}</Badge>
                  <Badge tone={batchResult.batch.anomalous_events > 0 ? "red" : "emerald"}>
                    {batchResult.batch.anomalous_events} anomalous
                  </Badge>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {onAskAi ? (
                    <button
                      type="button"
                      onClick={() => onAskAi(batchResult.batch.import_batch_id)}
                      className="inline-flex items-center gap-1 rounded-md border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/20"
                    >
                      <Bot className="h-3 w-3" />
                      <span>Ask AI</span>
                    </button>
                  ) : null}
                  <button
                    type="button"
                    onClick={() =>
                      bookmarkEvidence({
                        entityType: "login",
                        entityId: batchResult.batch.import_batch_id,
                        title: `Auth Batch ${batchResult.batch.import_batch_id.slice(0, 8)}`,
                        subtitle: `${batchResult.batch.anomalous_events}/${batchResult.batch.total_events} anomalous · peak ${batchResult.batch.max_anomaly_score.toFixed(2)}`,
                        severityOrVerdict:
                          batchResult.batch.anomalous_events > 0 ? "anomalous" : "baseline",
                      })
                    }
                    className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-[#06090f] px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:border-cyan-400/40"
                  >
                    {isBookmarked("login", batchResult.batch.import_batch_id) ? (
                      <BookmarkCheck className="h-3 w-3" />
                    ) : (
                      <Bookmark className="h-3 w-3" />
                    )}
                    <span>
                      {isBookmarked("login", batchResult.batch.import_batch_id)
                        ? "Bookmarked"
                        : "Bookmark"}
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={handleExportBatchCsv}
                    className="inline-flex items-center gap-1 rounded-md border border-slate-800 bg-[#06090f] px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:border-emerald-500/40"
                  >
                    <Download className="h-3 w-3" />
                    <span>Export CSV</span>
                  </button>
                </div>
              </div>

              <div className="grid gap-5 border-t border-slate-800/80 pt-4 md:grid-cols-2">
                <div className="border-l-2 border-slate-700 pl-3.5">
                  <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    Batch Summary
                  </p>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-200">
                    {batchResult.explanation}
                  </p>
                </div>
                <div className="border-l-2 border-emerald-500/60 pl-3.5">
                  <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-emerald-400">
                    Recommended Response
                  </p>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-200">
                    {batchResult.recommended_action}
                  </p>
                </div>
              </div>

              {hourlyChartData.length > 0 ? (
                <div className="mt-5 border-t border-slate-800/80 pt-4">
                  <p className="mb-3 font-mono text-[11px] uppercase tracking-wider text-slate-400">
                    Hourly Authentication Distribution (UTC)
                  </p>
                  <div className="h-[208px] w-full min-w-0">
                    <ResponsiveContainer
                      width="100%"
                      height={208}
                      initialDimension={{ width: 640, height: 208 }}
                    >
                      <BarChart data={hourlyChartData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#182232" />
                        <XAxis dataKey="hour" stroke="#64748b" fontSize={11} />
                        <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: "#080c13",
                            borderColor: "#1e293b",
                            borderRadius: "8px",
                            fontSize: "12px",
                          }}
                        />
                        <Bar
                          dataKey="normal"
                          name="Normal"
                          fill="#10b981"
                          animationDuration={420}
                          radius={[4, 4, 0, 0]}
                        />
                        <Bar
                          dataKey="anomalous"
                          name="Anomalous"
                          fill="#f43f5e"
                          animationDuration={420}
                          radius={[4, 4, 0, 0]}
                        />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              ) : null}
            </Card>

            <div className="st-panel rounded-xl p-5">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                  Scored Login Events ({filteredEvents.length})
                </h3>
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <input
                    type="text"
                    value={userFilter}
                    onChange={(e) => setUserFilter(e.target.value)}
                    placeholder="Filter username or IP..."
                    className="rounded-lg border border-slate-800 bg-[#06090f] px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none"
                  />
                  <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-slate-800 bg-[#06090f] px-3 py-1.5 text-slate-300">
                    <input
                      type="checkbox"
                      checked={anomalousOnly}
                      onChange={(e) => setAnomalousOnly(e.target.checked)}
                      className="rounded border-slate-700"
                    />
                    <span>Anomalies Only</span>
                  </label>
                </div>
              </div>

              <div className="st-table-scroll mt-4">
                <table className="w-full text-left text-xs">
                  <thead className="st-sticky-thead border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-500">
                    <tr>
                      <th className="py-2 pr-3">Timestamp (UTC)</th>
                      <th className="py-2 pr-3">Account</th>
                      <th className="py-2 pr-3">Source IP & Geo</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2 pr-3">Score</th>
                      <th className="py-2">Anomaly Drivers</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {filteredEvents.map((ev) => (
                      <tr key={ev.id} className={ev.is_anomalous ? "bg-rose-500/5" : ""}>
                        <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-[11px] text-slate-400">
                          {new Date(ev.event_timestamp).toISOString().replace(".000Z", "Z")}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-slate-200">{ev.username}</td>
                        <td className="py-2.5 pr-3 font-mono text-slate-300">
                          <div className="inline-flex items-center gap-1.5">
                            <span>
                              {ev.source_ip}
                              {ev.country_code ? ` (${ev.country_code})` : ""}
                            </span>
                            {onLookupIp ? (
                              <button
                                type="button"
                                onClick={() => onLookupIp(ev.source_ip)}
                                title="Pivot IP in Threat Intel"
                                className="rounded border border-slate-800 p-0.5 text-cyan-300 hover:border-cyan-400/40"
                              >
                                <Search className="h-3 w-3" />
                              </button>
                            ) : null}
                          </div>
                        </td>
                        <td className="py-2.5 pr-3">
                          <Badge tone={ev.status === "success" ? "emerald" : "orange"}>
                            {ev.status}
                          </Badge>
                        </td>
                        <td className="py-2.5 pr-3">
                          <Badge tone={ev.is_anomalous ? "red" : "neutral"}>
                            {ev.anomaly_score.toFixed(2)}
                          </Badge>
                        </td>
                        <td className="py-2.5 text-[11px] text-slate-300">
                          {ev.anomaly_reasons.length > 0 ? (
                            <ul className="space-y-0.5">
                              {ev.anomaly_reasons.map((r) => (
                                <li key={r} className="flex items-start gap-1">
                                  <ShieldAlert className="mt-0.5 h-3 w-3 shrink-0 text-rose-400" />
                                  <span>{r}</span>
                                </li>
                              ))}
                            </ul>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-emerald-400">
                              <ShieldCheck className="h-3.5 w-3.5" />
                              <span>Baseline behavior</span>
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </motion.div>
        ) : null}

      <div className="grid gap-6 lg:grid-cols-12">
        <div className="st-panel rounded-xl p-5 lg:col-span-5">
          <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
            Recent Authentication Batches
          </h3>
          <div className="mt-4">
            {loadingBatches ? (
              <p className="text-xs text-slate-400">Loading ingestion batches...</p>
            ) : batches.length === 0 ? (
              <div className="flex items-center gap-2 rounded-lg border border-slate-800/80 bg-[#06090f] p-4 text-xs text-slate-400">
                <AlertTriangle className="h-4 w-4 text-slate-500" />
                <span>No login CSV batches ingested yet.</span>
              </div>
            ) : (
              <div className="divide-y divide-slate-800/70">
                {batches.map((b) => (
                  <div
                    key={b.import_batch_id}
                    className="flex flex-col gap-2 py-3 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="space-y-1 text-xs">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-mono text-slate-200">
                          Batch {b.import_batch_id.slice(0, 8)}
                        </span>
                        <Badge tone={b.anomalous_events > 0 ? "red" : "emerald"}>
                          {b.anomalous_events} / {b.total_events}
                        </Badge>
                      </div>
                      <p className="text-[11px] text-slate-400">
                        {b.unique_users} user(s) · {b.unique_ips} IP(s) · Peak{" "}
                        {b.max_anomaly_score.toFixed(2)}
                      </p>
                    </div>
                    <div className="flex items-center gap-1.5">
                      {onAskAi ? (
                        <button
                          type="button"
                          onClick={() => onAskAi(b.import_batch_id)}
                          className="inline-flex items-center gap-1 rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-1 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/20"
                        >
                          <Bot className="h-3 w-3" />
                          <span>Ask AI</span>
                        </button>
                      ) : null}
                      <button
                        type="button"
                        onClick={() => void handleOpenBatch(b.import_batch_id)}
                        className="rounded-md border border-slate-800 bg-[#06090f] px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:border-cyan-400/40"
                      >
                        View Batch
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        <div className="st-panel rounded-xl p-5 lg:col-span-7">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                Workspace Login Events Explorer
              </h3>
              <p className="text-xs text-slate-400">
                Server-paginated telemetry across all ingested CSV batches.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <input
                type="text"
                value={explorerUser}
                onChange={(e) => {
                  setExplorerUser(e.target.value);
                  setExplorerPage(1);
                }}
                placeholder="Search username..."
                className="w-36 rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none"
              />
              <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 text-slate-300">
                <input
                  type="checkbox"
                  checked={explorerAnomOnly}
                  onChange={(e) => {
                    setExplorerAnomOnly(e.target.checked);
                    setExplorerPage(1);
                  }}
                />
                <span>Anomalies Only</span>
              </label>
            </div>
          </div>

          <div className="st-table-scroll mt-4">
            {loadingExplorer ? (
              <SkeletonTable rows={4} />
            ) : explorerEvents.length === 0 ? (
              <p className="py-4 text-xs text-slate-400">
                No matching login events found in this workspace.
              </p>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="st-sticky-thead border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="py-2 pr-3">Timestamp</th>
                    <th className="py-2 pr-3">Username</th>
                    <th className="py-2 pr-3">IP & Location</th>
                    <th className="py-2 pr-3">Score</th>
                    <th className="py-2">Drivers</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {explorerEvents.map((ev) => (
                    <tr key={ev.id}>
                      <td className="whitespace-nowrap py-2 pr-3 font-mono text-[11px] text-slate-400">
                        {new Date(ev.event_timestamp).toISOString().replace(".000Z", "Z")}
                      </td>
                      <td className="py-2 pr-3 font-mono text-slate-200">{ev.username}</td>
                      <td className="py-2 pr-3 font-mono text-slate-300">
                        <div className="inline-flex items-center gap-1.5">
                          <span>
                            {ev.source_ip}
                            {ev.country_code ? ` (${ev.country_code})` : ""}
                          </span>
                          {onLookupIp ? (
                            <button
                              type="button"
                              onClick={() => onLookupIp(ev.source_ip)}
                              className="rounded border border-slate-800 p-0.5 text-cyan-300 hover:border-cyan-400/40"
                              title="Pivot IP in Threat Intel"
                            >
                              <Search className="h-3 w-3" />
                            </button>
                          ) : null}
                        </div>
                      </td>
                      <td className="py-2 pr-3">
                        <Badge tone={ev.is_anomalous ? "red" : "neutral"}>
                          {ev.anomaly_score.toFixed(2)}
                        </Badge>
                      </td>
                      <td className="py-2 text-[11px] text-slate-400">
                        {ev.anomaly_reasons[0] ?? "Baseline behavior"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          {explorerTotalPages > 1 ? (
            <div className="mt-3 flex items-center justify-end gap-2 text-xs">
              <button
                type="button"
                disabled={explorerPage <= 1}
                onClick={() => setExplorerPage((p) => p - 1)}
                className="rounded-md border border-slate-800 px-3 py-1 text-slate-300 disabled:opacity-40"
              >
                Previous
              </button>
              <span className="font-mono text-slate-400">
                Page {explorerPage} / {explorerTotalPages}
              </span>
              <button
                type="button"
                disabled={explorerPage >= explorerTotalPages}
                onClick={() => setExplorerPage((p) => p + 1)}
                className="rounded-md border border-slate-800 px-3 py-1 text-slate-300 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}
