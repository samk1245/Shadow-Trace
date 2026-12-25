import { motion, useReducedMotion } from "framer-motion";
import {
  Activity,
  ArrowUpDown,
  Bookmark,
  BookmarkCheck,
  Clock,
  Download,
  FileSearch,
  Globe,
  MailWarning,
  Radar,
  RefreshCw,
  Search,
  ShieldAlert,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  emailAnalyzerApi,
  fileAnalyzerApi,
  incidentsApi,
  loginAnalyzerApi,
  threatsApi,
  urlAnalyzerApi,
} from "../../lib/api";
import { cn } from "../../lib/cn";
import { downloadCsvFile, downloadJsonFile } from "../../lib/csv";
import { useEvidenceVault, type VaultEntityType } from "../../lib/investigationStore";
import type { NavSectionId } from "../../types/navigation";
import { Badge, type BadgeTone } from "../ui/Badge";
import { SkeletonTable } from "../ui/MotionPrimitives";

interface TimelineEntry {
  id: string;
  entityType: VaultEntityType;
  entityId: string;
  title: string;
  detail: string;
  severityOrVerdict: string;
  timestamp: string;
  targetSection: NavSectionId;
}

interface InvestigationTimelineProps {
  workspaceId: string;
  onNavigateModule: (sectionId: NavSectionId) => void;
}

const TYPE_META: Record<
  VaultEntityType,
  { label: string; icon: typeof Globe; tone: BadgeTone; dotClass: string }
> = {
  incident: {
    label: "Incident",
    icon: ShieldAlert,
    tone: "red",
    dotClass: "bg-rose-400 shadow-[0_0_8px_rgba(244,63,94,0.7)]",
  },
  url: {
    label: "URL Scan",
    icon: Globe,
    tone: "cyan",
    dotClass: "bg-cyan-400 shadow-[0_0_8px_rgba(34,211,238,0.65)]",
  },
  file: {
    label: "File Scan",
    icon: FileSearch,
    tone: "orange",
    dotClass: "bg-orange-400 shadow-[0_0_8px_rgba(251,146,60,0.65)]",
  },
  email: {
    label: "Email Scan",
    icon: MailWarning,
    tone: "amber",
    dotClass: "bg-amber-400 shadow-[0_0_8px_rgba(251,191,36,0.6)]",
  },
  login: {
    label: "Login Batch",
    icon: Activity,
    tone: "lime",
    dotClass: "bg-lime-400 shadow-[0_0_8px_rgba(163,230,53,0.6)]",
  },
  ioc: {
    label: "IOC",
    icon: Radar,
    tone: "emerald",
    dotClass: "bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.65)]",
  },
};

export function InvestigationTimeline({
  workspaceId,
  onNavigateModule,
}: InvestigationTimelineProps) {
  const prefersReduced = useReducedMotion();
  const [entries, setEntries] = useState<TimelineEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [filterType, setFilterType] = useState<VaultEntityType | "">("");
  const [verdictFilter, setVerdictFilter] = useState<"" | "high_risk" | "medium_risk" | "low_risk">("");
  const [dateRange, setDateRange] = useState<"all" | "24h" | "7d" | "30d">("all");
  const [sortOrder, setSortOrder] = useState<"desc" | "asc">("desc");
  const [visibleCount, setVisibleCount] = useState(25);
  const [query, setQuery] = useState("");
  const { bookmarkEvidence, isBookmarked } = useEvidenceVault(workspaceId);

  const loadTimeline = useCallback(async () => {
    setLoading(true);
    try {
      const [urls, files, emails, logins, incidents, iocs] = await Promise.all([
        urlAnalyzerApi.getHistory({ page: 1, pageSize: 8 }).catch(() => null),
        fileAnalyzerApi.getHistory({ page: 1, pageSize: 8 }).catch(() => null),
        emailAnalyzerApi.getHistory({ page: 1, pageSize: 8 }).catch(() => null),
        loginAnalyzerApi.getBatches(8).catch(() => null),
        incidentsApi.list({ page: 1, pageSize: 8 }).catch(() => null),
        threatsApi.list({ page: 1, pageSize: 8 }).catch(() => null),
      ]);

      const combined: TimelineEntry[] = [];

      for (const u of urls?.items ?? []) {
        combined.push({
          id: `url:${u.id}`,
          entityType: "url",
          entityId: u.id,
          title: u.normalized_url,
          detail: `Domain ${u.registered_domain} · Risk ${u.risk_score}/100`,
          severityOrVerdict: u.classification,
          timestamp: u.created_at,
          targetSection: "url-analyzer",
        });
      }

      for (const f of files?.items ?? []) {
        combined.push({
          id: `file:${f.id}`,
          entityType: "file",
          entityId: f.id,
          title: f.sanitized_filename,
          detail: `${f.magic_type} · SHA-256 ${f.sha256_hash.slice(0, 14)}...`,
          severityOrVerdict: f.classification,
          timestamp: f.created_at,
          targetSection: "file-analyzer",
        });
      }

      for (const e of emails?.items ?? []) {
        combined.push({
          id: `email:${e.id}`,
          entityType: "email",
          entityId: e.id,
          title: e.subject ?? e.sender_email ?? "Email Analysis",
          detail: `Sender ${e.sender_email ?? "unknown"} · SPF=${e.spf_status} DMARC=${e.dmarc_status}`,
          severityOrVerdict: e.classification,
          timestamp: e.created_at,
          targetSection: "email-intelligence",
        });
      }

      for (const b of logins?.batches ?? []) {
        combined.push({
          id: `login:${b.import_batch_id}`,
          entityType: "login",
          entityId: b.import_batch_id,
          title: `Auth Batch ${b.import_batch_id.slice(0, 8)}`,
          detail: `${b.anomalous_events}/${b.total_events} anomalous · ${b.unique_users} users · peak ${b.max_anomaly_score.toFixed(2)}`,
          severityOrVerdict: b.anomalous_events > 0 ? "anomalous" : "baseline",
          timestamp: b.created_at,
          targetSection: "login-monitoring",
        });
      }

      for (const inc of incidents?.items ?? []) {
        combined.push({
          id: `incident:${inc.id}`,
          entityType: "incident",
          entityId: inc.id,
          title: inc.title,
          detail: `Status ${inc.status} · Risk ${inc.risk_score}/100 · ${inc.linked_ioc_count} IOC(s)`,
          severityOrVerdict: inc.severity,
          timestamp: inc.created_at,
          targetSection: "incident-reports",
        });
      }

      for (const ioc of iocs?.items ?? []) {
        combined.push({
          id: `ioc:${ioc.id}`,
          entityType: "ioc",
          entityId: ioc.id,
          title: `[${ioc.ioc_type.toUpperCase()}] ${ioc.ioc_value}`,
          detail: `${ioc.category} · ${ioc.is_confirmed_malicious ? "Confirmed" : ioc.source}`,
          severityOrVerdict: ioc.severity,
          timestamp: ioc.last_seen_at,
          targetSection: "threat-intelligence",
        });
      }

      combined.sort(
        (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime(),
      );
      setEntries(combined);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadTimeline();
  }, [loadTimeline, workspaceId]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const highRiskSet = new Set(["malicious", "critical", "high", "anomalous"]);
    const medRiskSet = new Set(["suspicious", "medium"]);
    const nowMs = Date.now();
    const rangeMsMap: Record<"24h" | "7d" | "30d", number> = {
      "24h": 24 * 60 * 60 * 1000,
      "7d": 7 * 24 * 60 * 60 * 1000,
      "30d": 30 * 24 * 60 * 60 * 1000,
    };

    const list = entries.filter((entry) => {
      if (filterType && entry.entityType !== filterType) {
        return false;
      }
      if (dateRange !== "all") {
        const ts = new Date(entry.timestamp).getTime();
        if (Number.isFinite(ts) && nowMs - ts > rangeMsMap[dateRange]) {
          return false;
        }
      }
      if (verdictFilter) {
        const v = entry.severityOrVerdict.toLowerCase();
        if (verdictFilter === "high_risk" && !highRiskSet.has(v)) {
          return false;
        }
        if (verdictFilter === "medium_risk" && !medRiskSet.has(v)) {
          return false;
        }
        if (verdictFilter === "low_risk" && (highRiskSet.has(v) || medRiskSet.has(v))) {
          return false;
        }
      }
      if (
        q &&
        !entry.title.toLowerCase().includes(q) &&
        !entry.detail.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });

    return [...list].sort((a, b) => {
      const diff = new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime();
      return sortOrder === "desc" ? diff : -diff;
    });
  }, [dateRange, entries, filterType, query, sortOrder, verdictFilter]);

  function handleExportCsv() {
    downloadCsvFile(
      "shadowtrace-investigation-timeline.csv",
      ["Timestamp", "Category", "Verdict/Severity", "Title", "Detail"],
      filtered.map((item) => [
        item.timestamp,
        TYPE_META[item.entityType].label,
        item.severityOrVerdict,
        item.title,
        item.detail,
      ]),
    );
  }

  function handleExportJson() {
    downloadJsonFile("shadowtrace-investigation-timeline.json", filtered);
  }

  return (
    <div className="st-panel rounded-xl p-5 sm:p-6">
      <div className="flex flex-col gap-3 border-b border-slate-800/80 pb-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-2.5">
          <Clock className="h-4 w-4 text-cyan-400" />
          <div>
            <h3 className="font-[var(--font-display)] text-base font-semibold text-slate-100">
              Digital Investigation Timeline
            </h3>
            <p className="text-xs text-slate-400">
              Chronological feed of persisted scans, IOC sightings, and incident correlations.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="relative">
            <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter timeline..."
              className="w-44 rounded-lg border border-slate-800 bg-[#05070b] py-1.5 pr-2.5 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/50 focus:outline-none"
            />
          </div>

          <select
            aria-label="Filter timeline category"
            value={filterType}
            onChange={(e) => {
              setFilterType(e.target.value as VaultEntityType | "");
              setVisibleCount(25);
            }}
            className="rounded-lg border border-slate-800 bg-[#05070b] px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none"
          >
            <option value="">All Events</option>
            <option value="incident">Incidents</option>
            <option value="url">URL Scans</option>
            <option value="file">File Scans</option>
            <option value="email">Email Scans</option>
            <option value="login">Login Batches</option>
            <option value="ioc">IOCs</option>
          </select>

          <select
            aria-label="Filter timeline severity"
            value={verdictFilter}
            onChange={(e) => {
              setVerdictFilter(e.target.value as "" | "high_risk" | "medium_risk" | "low_risk");
              setVisibleCount(25);
            }}
            className="rounded-lg border border-slate-800 bg-[#05070b] px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none"
          >
            <option value="">All Verdicts</option>
            <option value="high_risk">Malicious / High</option>
            <option value="medium_risk">Suspicious / Medium</option>
            <option value="low_risk">Benign / Low</option>
          </select>

          <select
            aria-label="Filter timeline date range"
            value={dateRange}
            onChange={(e) => {
              setDateRange(e.target.value as "all" | "24h" | "7d" | "30d");
              setVisibleCount(25);
            }}
            className="rounded-lg border border-slate-800 bg-[#05070b] px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none"
          >
            <option value="all">All Time</option>
            <option value="24h">Last 24h</option>
            <option value="7d">Last 7d</option>
            <option value="30d">Last 30d</option>
          </select>

          <button
            type="button"
            onClick={() => void loadTimeline()}
            disabled={loading}
            aria-label="Refresh timeline"
            className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-[#05070b] px-2.5 py-1.5 text-xs text-slate-200 transition hover:border-cyan-400/40 disabled:opacity-50"
          >
            <RefreshCw className={cn("h-3.5 w-3.5 text-cyan-400", loading && "animate-spin")} />
            <span>Refresh</span>
          </button>

          <button
            type="button"
            onClick={() => setSortOrder((prev) => (prev === "desc" ? "asc" : "desc"))}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-[#05070b] px-2.5 py-1.5 text-xs text-slate-200 transition hover:border-cyan-400/40"
          >
            <ArrowUpDown className="h-3.5 w-3.5 text-cyan-400" />
            <span>{sortOrder === "desc" ? "Newest" : "Oldest"}</span>
          </button>

          <button
            type="button"
            disabled={filtered.length === 0}
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-[#05070b] px-2.5 py-1.5 text-xs text-slate-200 transition hover:border-emerald-400/40 disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5 text-emerald-400" />
            <span>CSV</span>
          </button>

          <button
            type="button"
            disabled={filtered.length === 0}
            onClick={handleExportJson}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-[#05070b] px-2.5 py-1.5 text-xs text-slate-200 transition hover:border-emerald-400/40 disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5 text-cyan-400" />
            <span>JSON</span>
          </button>
        </div>
      </div>

      <div className="mt-5 max-h-[420px] overflow-y-auto pr-1">
        {loading ? (
          <SkeletonTable rows={4} />
        ) : filtered.length === 0 ? (
          <div className="rounded-lg border border-slate-800/80 bg-[#06090f] p-6 text-center text-xs text-slate-400">
            No workspace investigation events match the active filter yet. Run a URL, file, email,
            or login analysis to populate the chronological timeline.
          </div>
        ) : (
          <ol className="relative ml-3 space-y-3 border-l border-slate-800/90 pl-5">
            {filtered.slice(0, visibleCount).map((entry, idx) => {
              const meta = TYPE_META[entry.entityType];
              const Icon = meta.icon;
              const saved = isBookmarked(entry.entityType, entry.entityId);

              return (
                <motion.li
                  key={entry.id}
                  initial={prefersReduced ? false : { opacity: 0, x: -12 }}
                  animate={{ opacity: 1, x: 0 }}
                  transition={{ duration: 0.24, delay: Math.min(idx * 0.03, 0.3), ease: [0.22, 1, 0.36, 1] }}
                  className="group relative rounded-lg border border-slate-800/75 bg-[#080c13] px-4 py-3 text-xs transition hover:border-slate-700"
                >
                  <span className="absolute -left-[27px] top-4 flex h-3 w-3 items-center justify-center rounded-full border border-slate-700 bg-[#05070b]">
                    <span className={cn("h-1.5 w-1.5 rounded-full", meta.dotClass)} />
                  </span>

                  <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge tone={meta.tone}>
                          <Icon className="h-3 w-3" />
                          <span>{meta.label}</span>
                        </Badge>
                        <Badge
                          tone={
                            entry.severityOrVerdict === "malicious" ||
                            entry.severityOrVerdict === "critical" ||
                            entry.severityOrVerdict === "high" ||
                            entry.severityOrVerdict === "anomalous"
                              ? "red"
                              : entry.severityOrVerdict === "suspicious" ||
                                  entry.severityOrVerdict === "medium"
                                ? "orange"
                                : "emerald"
                          }
                        >
                          {entry.severityOrVerdict}
                        </Badge>
                        <span className="font-mono text-[10px] text-slate-500">
                          {new Date(entry.timestamp).toLocaleString()}
                        </span>
                      </div>
                      <p className="truncate font-mono text-xs font-medium text-slate-100">
                        {entry.title}
                      </p>
                      <p className="truncate text-[11px] text-slate-400">{entry.detail}</p>
                    </div>

                    <div className="flex shrink-0 items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() =>
                          bookmarkEvidence({
                            entityType: entry.entityType,
                            entityId: entry.entityId,
                            title: entry.title,
                            subtitle: entry.detail,
                            severityOrVerdict: entry.severityOrVerdict,
                          })
                        }
                        title={saved ? "Bookmarked in Evidence Vault" : "Bookmark to Evidence Vault"}
                        className="rounded-md border border-slate-800 bg-[#05070b] p-1.5 text-slate-300 transition hover:border-cyan-400/40 hover:text-cyan-300"
                      >
                        {saved ? (
                          <BookmarkCheck className="h-3.5 w-3.5 text-cyan-300" />
                        ) : (
                          <Bookmark className="h-3.5 w-3.5" />
                        )}
                      </button>

                      <button
                        type="button"
                        onClick={() => onNavigateModule(entry.targetSection)}
                        className="rounded-md border border-slate-800 bg-[#05070b] px-2.5 py-1 text-[11px] font-medium text-cyan-300 transition hover:border-emerald-500/40 hover:text-emerald-300"
                      >
                        Inspect
                      </button>
                    </div>
                  </div>
                </motion.li>
              );
            })}
          </ol>
        )}
        {!loading && filtered.length > visibleCount ? (
          <div className="mt-4 flex justify-center">
            <button
              type="button"
              onClick={() => setVisibleCount((prev) => prev + 25)}
              className="rounded-lg border border-slate-800 bg-[#05070b] px-4 py-1.5 text-xs font-medium text-cyan-300 transition hover:border-cyan-400/40"
            >
              Show More ({filtered.length - visibleCount} remaining)
            </button>
          </div>
        ) : null}
      </div>
    </div>
  );
}
