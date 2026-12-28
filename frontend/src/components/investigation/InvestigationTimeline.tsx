import { motion, useReducedMotion } from "framer-motion";
import {
  Activity,
  ArrowUpDown,
  Bookmark,
  BookmarkCheck,
  Clock,
  Download,
  FileSearch,
  FileText,
  Globe,
  MailWarning,
  Radar,
  RefreshCw,
  ScrollText,
  Search,
  ShieldAlert,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { activityApi } from "../../lib/api";
import { cn } from "../../lib/cn";
import { downloadBlobFile } from "../../lib/csv";
import { useEvidenceVault, type VaultEntityType } from "../../lib/investigationStore";
import type {
  ActivityCategory,
  ActivityEventItem,
  ActivityRiskLevel,
} from "../../types/intelligence";
import type { NavSectionId } from "../../types/navigation";
import { Badge, type BadgeTone } from "../ui/Badge";
import { EmptyState } from "../ui/EmptyState";
import { SkeletonTable } from "../ui/MotionPrimitives";
import { StatusBanner } from "../ui/StatusBanner";

interface InvestigationTimelineProps {
  workspaceId: string;
  onNavigateModule: (sectionId: NavSectionId) => void;
  onOpenRecord?: (
    module: ActivityCategory,
    recordId: string,
    meta?: { title?: string; subtitle?: string; verdict?: string },
  ) => void;
}

const TYPE_META: Record<
  ActivityCategory,
  { label: string; icon: typeof Globe; tone: BadgeTone; dotClass: string; section: NavSectionId }
> = {
  incident: {
    label: "Incident",
    icon: ShieldAlert,
    tone: "red",
    dotClass: "bg-rose-400",
    section: "incident-reports",
  },
  url: {
    label: "URL Scan",
    icon: Globe,
    tone: "cyan",
    dotClass: "bg-cyan-400",
    section: "url-analyzer",
  },
  file: {
    label: "File Scan",
    icon: FileSearch,
    tone: "orange",
    dotClass: "bg-orange-400",
    section: "file-analyzer",
  },
  email: {
    label: "Email Scan",
    icon: MailWarning,
    tone: "amber",
    dotClass: "bg-amber-400",
    section: "email-intelligence",
  },
  login: {
    label: "Login Batch",
    icon: Activity,
    tone: "lime",
    dotClass: "bg-lime-400",
    section: "login-monitoring",
  },
  ioc: {
    label: "IOC",
    icon: Radar,
    tone: "emerald",
    dotClass: "bg-emerald-400",
    section: "threat-intelligence",
  },
  audit: {
    label: "Audit Event",
    icon: ScrollText,
    tone: "neutral",
    dotClass: "bg-slate-400",
    section: "settings",
  },
};

function computePresetDateFrom(range: "all" | "24h" | "7d" | "30d"): string | undefined {
  if (range === "all") {
    return undefined;
  }
  const msMap: Record<"24h" | "7d" | "30d", number> = {
    "24h": 24 * 60 * 60 * 1000,
    "7d": 7 * 24 * 60 * 60 * 1000,
    "30d": 30 * 24 * 60 * 60 * 1000,
  };
  return new Date(Date.now() - msMap[range]).toISOString();
}

export function InvestigationTimeline({
  workspaceId,
  onNavigateModule,
  onOpenRecord,
}: InvestigationTimelineProps) {
  const prefersReduced = useReducedMotion();
  const [entries, setEntries] = useState<ActivityEventItem[]>([]);
  const [countsByCat, setCountsByCat] = useState<Record<string, number>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);

  const [filterType, setFilterType] = useState<ActivityCategory | "">("");
  const [riskFilter, setRiskFilter] = useState<ActivityRiskLevel | "">("");
  const [dateRange, setDateRange] = useState<"all" | "24h" | "7d" | "30d">("all");
  const [sortOrder, setSortOrder] = useState<"desc" | "asc">("desc");
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(0);
  const [totalItems, setTotalItems] = useState(0);

  const { bookmarkEvidence, isBookmarked } = useEvidenceVault(workspaceId);

  const loadTimeline = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await activityApi.list({
        page,
        pageSize: 20,
        q: query,
        category: filterType,
        riskLevel: riskFilter,
        dateFrom: computePresetDateFrom(dateRange),
        sortDir: sortOrder,
      });
      setEntries(data?.items ?? []);
      setCountsByCat(data?.counts_by_category ?? {});
      setTotalPages(data?.pagination?.total_pages ?? 0);
      setTotalItems(data?.pagination?.total_items ?? (data?.items?.length ?? 0));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load activity monitor.");
      setEntries([]);
    } finally {
      setLoading(false);
    }
  }, [dateRange, filterType, page, query, riskFilter, sortOrder]);

  useEffect(() => {
    void loadTimeline();
  }, [loadTimeline, workspaceId]);

  async function handleExport(format: "csv" | "json" | "pdf") {
    setExporting(true);
    setError(null);
    try {
      const blob = await activityApi.exportBlob(format, {
        q: query,
        category: filterType,
        riskLevel: riskFilter,
        dateFrom: computePresetDateFrom(dateRange),
        sortDir: sortOrder,
      });
      downloadBlobFile(blob, `shadowtrace-activity-report.${format}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Activity export failed.");
    } finally {
      setExporting(false);
    }
  }

  return (
    <div className="st-panel rounded-xl p-5 sm:p-6">
      <div className="flex flex-col gap-3 border-b border-slate-800/80 pb-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex items-center gap-2.5">
          <Clock className="h-4 w-4 text-emerald-400" />
          <div>
            <h3 className="font-[var(--font-display)] text-base font-semibold text-slate-100">
              Digital Investigation Timeline
            </h3>
            <p className="text-xs text-slate-400">
              Unified server-side activity stream across analyzers, IOCs, incidents, and audit trail ({totalItems} events).
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="relative">
            <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(1);
              }}
              placeholder="Search activity..."
              className="w-44 rounded-lg border border-slate-800 bg-[#05070b] py-1.5 pr-2.5 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/50 focus:outline-none"
            />
          </div>

          <select
            aria-label="Filter timeline category"
            value={filterType}
            onChange={(e) => {
              setFilterType(e.target.value as ActivityCategory | "");
              setPage(1);
            }}
            className="rounded-lg border border-slate-800 bg-[#05070b] px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none"
          >
            <option value="">All Categories</option>
            <option value="incident">Incidents ({countsByCat.incident ?? 0})</option>
            <option value="url">URL Scans ({countsByCat.url ?? 0})</option>
            <option value="file">File Scans ({countsByCat.file ?? 0})</option>
            <option value="email">Email Scans ({countsByCat.email ?? 0})</option>
            <option value="login">Login Batches ({countsByCat.login ?? 0})</option>
            <option value="ioc">IOCs ({countsByCat.ioc ?? 0})</option>
            <option value="audit">Audit Events ({countsByCat.audit ?? 0})</option>
          </select>

          <select
            aria-label="Filter timeline severity"
            value={riskFilter}
            onChange={(e) => {
              setRiskFilter(e.target.value as ActivityRiskLevel | "");
              setPage(1);
            }}
            className="rounded-lg border border-slate-800 bg-[#05070b] px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none"
          >
            <option value="">All Risk Levels</option>
            <option value="high">Malicious / High</option>
            <option value="medium">Suspicious / Medium</option>
            <option value="low">Benign / Low</option>
          </select>

          <select
            aria-label="Filter timeline date range"
            value={dateRange}
            onChange={(e) => {
              setDateRange(e.target.value as "all" | "24h" | "7d" | "30d");
              setPage(1);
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
            className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-[#05070b] px-2.5 py-1.5 text-xs text-slate-200 transition hover:border-emerald-400/40 disabled:opacity-50"
          >
            <RefreshCw className={cn("h-3.5 w-3.5 text-emerald-400", loading && "animate-spin")} />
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
            disabled={entries.length === 0 || exporting}
            onClick={() => void handleExport("csv")}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-[#05070b] px-2.5 py-1.5 text-xs text-slate-200 transition hover:border-emerald-400/40 disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5 text-emerald-400" />
            <span>CSV</span>
          </button>

          <button
            type="button"
            disabled={entries.length === 0 || exporting}
            onClick={() => void handleExport("pdf")}
            className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-[#05070b] px-2.5 py-1.5 text-xs text-slate-200 transition hover:border-cyan-400/40 disabled:opacity-50"
          >
            <FileText className="h-3.5 w-3.5 text-cyan-400" />
            <span>PDF</span>
          </button>
        </div>
      </div>

      {error ? (
        <div className="mt-4">
          <StatusBanner
            variant="error"
            title="Activity Stream Unavailable"
            description={error}
            actionLabel="Retry"
            onAction={() => void loadTimeline()}
          />
        </div>
      ) : null}

      <div className="mt-5 max-h-[460px] overflow-y-auto pr-1">
        {loading ? (
          <SkeletonTable rows={5} />
        ) : entries.length === 0 ? (
          <EmptyState
            icon={Clock}
            title="No workspace activity matches your filters"
            description="Run a URL, file, email, or login analysis—or broaden your date and risk filters—to inspect the chronological event feed."
            actionLabel={filterType || riskFilter || query || dateRange !== "all" ? "Reset Filters" : undefined}
            onAction={
              filterType || riskFilter || query || dateRange !== "all"
                ? () => {
                    setFilterType("");
                    setRiskFilter("");
                    setQuery("");
                    setDateRange("all");
                    setPage(1);
                  }
                : undefined
            }
          />
        ) : (
          <ol className="relative ml-3 space-y-2.5 border-l border-slate-800/90 pl-5">
            {entries.map((entry, idx) => {
              const meta = TYPE_META[entry.entity_type] ?? TYPE_META.ioc;
              const Icon = meta.icon;
              const canBookmark = entry.entity_type !== "audit";
              const saved = canBookmark
                ? isBookmarked(entry.entity_type as VaultEntityType, entry.entity_id)
                : false;

              return (
                <motion.li
                  key={entry.id}
                  initial={prefersReduced ? false : { opacity: 0, x: -8 }}
                  animate={{ opacity: 1, x: 0 }}
                  transition={{
                    duration: 0.18,
                    delay: Math.min(idx * 0.02, 0.2),
                    ease: [0.22, 1, 0.36, 1],
                  }}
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
                            entry.risk_level === "high"
                              ? "red"
                              : entry.risk_level === "medium"
                                ? "orange"
                                : "emerald"
                          }
                        >
                          {entry.verdict_or_severity}
                        </Badge>
                        {entry.actor_email ? (
                          <span className="font-mono text-[10px] text-slate-400">
                            {entry.actor_email}
                          </span>
                        ) : null}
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
                      {canBookmark ? (
                        <button
                          type="button"
                          onClick={() =>
                            bookmarkEvidence({
                              entityType: entry.entity_type as VaultEntityType,
                              entityId: entry.entity_id,
                              title: entry.title,
                              subtitle: entry.detail,
                              severityOrVerdict: entry.verdict_or_severity,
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
                      ) : null}

                      <button
                        type="button"
                        onClick={() => {
                          if (onOpenRecord) {
                            onOpenRecord(entry.entity_type, entry.entity_id, {
                              title: entry.title,
                              subtitle: entry.detail,
                              verdict: entry.verdict_or_severity,
                            });
                          } else {
                            onNavigateModule(meta.section);
                          }
                        }}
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
      </div>

      {totalPages > 1 ? (
        <div className="mt-4 flex items-center justify-between border-t border-slate-800/80 pt-3 text-xs text-slate-400">
          <span>
            Page {page} of {totalPages} ({totalItems} events)
          </span>
          <div className="flex gap-2">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="rounded-md border border-slate-800 px-3 py-1 text-slate-200 disabled:opacity-40"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => p + 1)}
              className="rounded-md border border-slate-800 px-3 py-1 text-slate-200 disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
