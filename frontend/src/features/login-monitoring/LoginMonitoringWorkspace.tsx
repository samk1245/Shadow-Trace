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
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";
import { SkeletonTable } from "../../components/ui/MotionPrimitives";
import { StatusBanner } from "../../components/ui/StatusBanner";
import { ApiClientError, loginAnalyzerApi } from "../../lib/api";
import { cn } from "../../lib/cn";
import { useEvidenceVault } from "../../lib/investigationStore";
import type {
  LoginBatchSummary,
  LoginEventResult,
  LoginLogAnalyzeResponse,
} from "../../types/analyses";
import type { RoleName } from "../../types/auth";

interface LoginMonitoringWorkspaceProps {
  activeRole: RoleName;
  workspaceId?: string;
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
  onAskAi,
  onLookupIp,
}: LoginMonitoringWorkspaceProps) {
  const { bookmarkEvidence, isBookmarked } = useEvidenceVault(workspaceId);
  const csvInputRef = useRef<HTMLInputElement | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [batchResult, setBatchResult] = useState<LoginLogAnalyzeResponse | null>(null);
  const [batches, setBatches] = useState<LoginBatchSummary[]>([]);
  const [loadingBatches, setLoadingBatches] = useState(true);
  const [anomalousOnly, setAnomalousOnly] = useState(false);
  const [userFilter, setUserFilter] = useState("");

  // Workspace-wide event explorer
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

  async function handleOpenBatch(batchId: string) {
    setError(null);
    try {
      const detail = await loginAnalyzerApi.getBatchDetail(batchId);
      setBatchResult(detail);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load batch details.");
    }
  }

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
    <div className="space-y-6">
      <Card elevated>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="emerald">Phases 5 & 6 Active</Badge>
              <Badge tone="blue">Isolation Forest + Behavioral Features</Badge>
            </div>
            <h2 className="mt-2 font-[var(--font-display)] text-2xl font-semibold tracking-tight text-slate-50">
              Login Anomaly Detection
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Validates exported authentication CSV logs and scores brute-force bursts, credential
              stuffing, off-hours access, and impossible travel using scikit-learn Isolation Forest.
            </p>
          </div>
        </div>

        <div className="mt-5 grid gap-4 lg:grid-cols-3">
          <div className="flex flex-col items-center justify-center rounded-2xl border-2 border-dashed border-slate-800 bg-[#06070a]/90 p-6 text-center lg:col-span-2">
            <Activity className="h-7 w-7 text-emerald-400" />
            <p className="mt-2 text-sm font-medium text-slate-100">
              {submitting ? "Scoring authentication batch..." : "Upload Authentication Log CSV"}
            </p>
            <p className="mt-1 text-xs text-slate-400">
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
                className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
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
                    className="rounded-xl border border-slate-800 bg-[#0d1017] px-3 py-2 font-mono text-[11px] text-amber-300 hover:border-amber-500/40"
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
                    className="rounded-xl border border-slate-800 bg-[#0d1017] px-3 py-2 font-mono text-[11px] text-emerald-300 hover:border-emerald-500/40"
                  >
                    Run Baseline CSV
                  </button>
                </>
              ) : (
                <span className="text-xs text-amber-300">
                  Viewer role is read-only. Analyst role required to ingest logs.
                </span>
              )}
            </div>
          </div>

          <div className="rounded-2xl border border-slate-800/80 bg-[#06070a] p-4 text-xs">
            <p className="font-semibold text-slate-200">Expected CSV Columns</p>
            <p className="mt-1.5 font-mono text-[11px] text-emerald-300">
              timestamp, username, source_ip, status
            </p>
            <p className="mt-2 text-slate-400">
              Optional enrichment columns:{" "}
              <span className="font-mono text-slate-300">
                country_code, city, user_agent, failure_reason
              </span>
            </p>
            <p className="mt-2 text-slate-400">
              Accepted status values:{" "}
              <span className="font-mono text-slate-300">success, failed, mfa_challenge</span>
            </p>
          </div>
        </div>
      </Card>

      {error ? (
        <StatusBanner variant="error" title="Login Log Ingestion Notice" description={error} />
      ) : null}

      {batchResult ? (
        <div className="space-y-6">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Card>
              <span className="text-xs text-slate-400">Processed Events</span>
              <p className="mt-2 font-[var(--font-display)] text-2xl font-bold text-slate-100">
                {batchResult.batch.total_events}
              </p>
              <p className="mt-1 font-mono text-[11px] text-slate-400">
                {batchResult.batch.unique_users} users · {batchResult.batch.unique_ips} IPs
              </p>
            </Card>
            <Card>
              <span className="text-xs text-slate-400">Flagged Anomalies</span>
              <p
                className={cn(
                  "mt-2 font-[var(--font-display)] text-2xl font-bold",
                  batchResult.batch.anomalous_events > 0 ? "text-rose-400" : "text-emerald-400",
                )}
              >
                {batchResult.batch.anomalous_events}
              </p>
              <p className="mt-1 font-mono text-[11px] text-slate-400">
                {batchResult.batch.failed_events} failed attempts
              </p>
            </Card>
            <Card>
              <span className="text-xs text-slate-400">Peak Anomaly Score</span>
              <p className="mt-2 font-[var(--font-display)] text-2xl font-bold text-amber-300">
                {batchResult.batch.max_anomaly_score.toFixed(2)}
              </p>
              <p className="mt-1 font-mono text-[11px] text-slate-400">0.00–1.00 normalized</p>
            </Card>
            <Card>
              <span className="text-xs text-slate-400">Active ML Pipeline</span>
              <p className="mt-2 truncate font-mono text-sm font-semibold text-sky-300">
                {batchResult.batch.model_version}
              </p>
              <p className="mt-1 text-[11px] text-slate-400">IsolationForest + Sliding Burst</p>
            </Card>
          </div>

          <Card elevated>
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone="blue">Batch {batchResult.batch.import_batch_id.slice(0, 8)}</Badge>
                <Badge tone={batchResult.batch.anomalous_events > 0 ? "red" : "emerald"}>
                  {batchResult.batch.anomalous_events} anomalous
                </Badge>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {onAskAi ? (
                  <button
                    type="button"
                    onClick={() => onAskAi(batchResult.batch.import_batch_id)}
                    className="inline-flex items-center gap-1 rounded-lg border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 text-[11px] font-medium text-sky-300 hover:bg-sky-500/20"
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
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-[#06070a] px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:border-cyan-400/40"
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
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-[#06070a] px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:border-emerald-500/40"
                >
                  <Download className="h-3 w-3" />
                  <span>Export CSV</span>
                </button>
              </div>
            </div>

            <div className="grid gap-4 md:grid-cols-2">
              <div className="rounded-xl border border-slate-800/80 bg-[#06070a] p-3.5">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Batch Summary
                </p>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-200">
                  {batchResult.explanation}
                </p>
              </div>
              <div className="rounded-xl border border-slate-800/80 bg-[#06070a] p-3.5">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-emerald-400">
                  Recommended Response
                </p>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-200">
                  {batchResult.recommended_action}
                </p>
              </div>
            </div>

            {hourlyChartData.length > 0 ? (
              <div className="mt-5">
                <p className="mb-2 text-xs font-medium text-slate-300">
                  Hourly Authentication Distribution (UTC)
                </p>
                <div className="h-52 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={hourlyChartData}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                      <XAxis dataKey="hour" stroke="#94a3b8" fontSize={11} />
                      <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#0a0c10",
                          borderColor: "#1e293b",
                          fontSize: "12px",
                        }}
                      />
                      <Bar dataKey="normal" name="Normal" fill="#10b981" radius={[4, 4, 0, 0]} />
                      <Bar
                        dataKey="anomalous"
                        name="Anomalous"
                        fill="#f43f5e"
                        radius={[4, 4, 0, 0]}
                      />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            ) : null}
          </Card>

          <Card>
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
                  className="rounded-xl border border-slate-800 bg-[#06070a] px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none"
                />
                <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-slate-800 bg-[#06070a] px-3 py-1.5 text-slate-300">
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
                              className="rounded border border-slate-800 p-0.5 text-sky-300 hover:border-sky-500/40"
                            >
                              <Search className="h-3 w-3" />
                            </button>
                          ) : null}
                        </div>
                      </td>
                      <td className="py-2.5 pr-3">
                        <Badge tone={ev.status === "success" ? "emerald" : "amber"}>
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
          </Card>
        </div>
      ) : null}

      <Card>
        <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
          Recent Authentication Log Batches
        </h3>
        <div className="mt-4">
          {loadingBatches ? (
            <p className="text-xs text-slate-400">Loading ingestion batches...</p>
          ) : batches.length === 0 ? (
            <div className="flex items-center gap-2 rounded-xl border border-slate-800/80 bg-[#06070a] p-4 text-xs text-slate-400">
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
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-slate-200">
                        Batch {b.import_batch_id.slice(0, 8)}
                      </span>
                      <Badge tone={b.anomalous_events > 0 ? "red" : "emerald"}>
                        {b.anomalous_events} / {b.total_events} anomalous
                      </Badge>
                      <Badge tone="blue">{b.model_version}</Badge>
                    </div>
                    <p className="text-[11px] text-slate-400">
                      {b.unique_users} user(s) · {b.unique_ips} IP(s) · Peak score{" "}
                      {b.max_anomaly_score.toFixed(2)}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    {onAskAi ? (
                      <button
                        type="button"
                        onClick={() => onAskAi(b.import_batch_id)}
                        className="inline-flex items-center gap-1 rounded-lg border border-sky-500/30 bg-sky-500/10 px-2.5 py-1.5 text-xs font-medium text-sky-300 hover:bg-sky-500/20"
                      >
                        <Bot className="h-3 w-3" />
                        <span>Ask AI</span>
                      </button>
                    ) : null}
                    <button
                      type="button"
                      onClick={() => void handleOpenBatch(b.import_batch_id)}
                      className="self-start rounded-lg border border-slate-800 bg-[#06070a] px-3 py-1.5 text-xs font-medium text-sky-300 hover:border-sky-500/40 sm:self-center"
                    >
                      View Batch
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </Card>

      <Card>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
              Workspace Login Events Explorer
            </h3>
            <p className="text-xs text-slate-400">
              Server-paginated login telemetry across all ingested CSV batches.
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
              className="rounded-xl border border-slate-800 bg-[#06070a] px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none"
            />
            <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-slate-800 bg-[#06070a] px-3 py-1.5 text-slate-300">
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
                            className="rounded border border-slate-800 p-0.5 text-sky-300 hover:border-sky-500/40"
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
              className="rounded-lg border border-slate-800 px-3 py-1 text-slate-300 disabled:opacity-40"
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
              className="rounded-lg border border-slate-800 px-3 py-1 text-slate-300 disabled:opacity-40"
            >
              Next
            </button>
          </div>
        ) : null}
      </Card>
    </div>
  );
}
