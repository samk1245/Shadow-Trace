import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import {
  Bookmark,
  BookmarkCheck,
  Bot,
  Download,
  FileText,
  Link2,
  Plus,
  Search,
  ShieldAlert,
  X,
} from "lucide-react";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { TextReveal } from "../../components/ui/AnimatedText";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";
import { SkeletonTable } from "../../components/ui/MotionPrimitives";
import { StatusBanner } from "../../components/ui/StatusBanner";
import { ApiClientError, activityApi, incidentsApi, reportsApi, threatsApi } from "../../lib/api";
import { cn } from "../../lib/cn";
import { downloadCsvFile } from "../../lib/csv";
import { useEvidenceVault } from "../../lib/investigationStore";
import type { RoleName } from "../../types/auth";
import type {
  IncidentStatus,
  RecordFocusTarget,
  SecurityIncidentDetail,
  SecurityIncidentItem,
  SeverityLevel,
  ThreatIndicatorItem,
} from "../../types/intelligence";

interface IncidentReportsWorkspaceProps {
  activeRole: RoleName;
  workspaceId?: string;
  focusRecord?: RecordFocusTarget | null;
  onAskAi?: (incidentId: string) => void;
}

const SEVERITY_TONE: Record<SeverityLevel, "neutral" | "orange" | "red"> = {
  low: "neutral",
  medium: "orange",
  high: "red",
  critical: "red",
};

const STATUS_TONE: Record<IncidentStatus, "red" | "orange" | "cyan" | "emerald"> = {
  open: "red",
  investigating: "orange",
  mitigated: "emerald",
  closed: "cyan",
};

export function IncidentReportsWorkspace({
  activeRole,
  workspaceId = "",
  focusRecord,
  onAskAi,
}: IncidentReportsWorkspaceProps) {
  const prefersReduced = useReducedMotion();
  const { bookmarkEvidence, isBookmarked } = useEvidenceVault(workspaceId);
  const [incidents, setIncidents] = useState<SecurityIncidentItem[]>([]);
  const [selected, setSelected] = useState<SecurityIncidentDetail | null>(null);
  const [workspaceIocs, setWorkspaceIocs] = useState<ThreatIndicatorItem[]>([]);
  const [linkIocId, setLinkIocId] = useState("");
  const [linkReason, setLinkReason] = useState("");
  const [newRec, setNewRec] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [statusFilter, setStatusFilter] = useState<IncidentStatus | "">("");
  const [severityFilter, setSeverityFilter] = useState<SeverityLevel | "">("");
  const [searchQuery, setSearchQuery] = useState("");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(0);
  const [totalItems, setTotalItems] = useState(0);
  const [sortBy, setSortBy] = useState<"created_at" | "risk_score" | "severity">("created_at");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");

  const [showCreate, setShowCreate] = useState(false);
  const [newTitle, setNewTitle] = useState("");
  const [newDesc, setNewDesc] = useState("");
  const [newSeverity, setNewSeverity] = useState<SeverityLevel>("high");
  const [newRisk, setNewRisk] = useState(75);
  const [busy, setBusy] = useState(false);

  const canWrite = activeRole !== "viewer";

  const loadIncidents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [res, iocList] = await Promise.all([
        incidentsApi.list({
          page,
          pageSize: 15,
          status: statusFilter,
          severity: severityFilter,
          q: searchQuery,
          dateFrom: dateFrom ? `${dateFrom}T00:00:00Z` : undefined,
          dateTo: dateTo ? `${dateTo}T23:59:59Z` : undefined,
          sortBy,
          sortDir,
        }),
        threatsApi.list({ page: 1, pageSize: 50 }).catch(() => null),
      ]);
      setIncidents(res?.items ?? []);
      setTotalPages(res?.pagination?.total_pages ?? 0);
      setTotalItems(res?.pagination?.total_items ?? (res?.items?.length ?? 0));
      setWorkspaceIocs(iocList?.items ?? []);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load incidents.");
    } finally {
      setLoading(false);
    }
  }, [dateFrom, dateTo, page, searchQuery, severityFilter, sortBy, sortDir, statusFilter]);

  useEffect(() => {
    void loadIncidents();
  }, [loadIncidents]);

  const handleInspect = useCallback(async (id: string) => {
    setError(null);
    try {
      const detail = await incidentsApi.getDetail(id);
      setSelected(detail);
      void activityApi
        .recordRecentAccess({
          entity_type: "incident",
          entity_id: detail.id,
          title: detail.title,
          subtitle: `Status ${detail.status} · Risk ${detail.risk_score}/100`,
          verdict_or_severity: detail.severity,
        })
        .catch(() => {});
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load incident details.");
    }
  }, []);

  useEffect(() => {
    if (focusRecord?.id) {
      void handleInspect(focusRecord.id);
    }
  }, [focusRecord, handleInspect]);

  async function handleUpdateStatus(id: string, status: IncidentStatus) {
    if (!canWrite) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const updated = await incidentsApi.update(id, { status });
      setSelected(updated);
      setNotice(`Incident status updated to '${status}' and workspace posture recalculated.`);
      await loadIncidents();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to update status.");
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateIncident(event: FormEvent) {
    event.preventDefault();
    if (!canWrite || newTitle.trim().length < 4 || newDesc.trim().length < 8) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const created = await incidentsApi.create({
        title: newTitle.trim(),
        description: newDesc.trim(),
        severity: newSeverity,
        risk_score: newRisk,
        recommendations: [
          "Isolate impacted hosts or accounts and revoke active sessions.",
          "Block correlated IOCs across DNS, email gateway, and firewall controls.",
        ],
      });
      setNewTitle("");
      setNewDesc("");
      setShowCreate(false);
      setSelected(created);
      setNotice("Security incident created and tracked.");
      await loadIncidents();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to create incident.");
    } finally {
      setBusy(false);
    }
  }

  async function handleDownloadPdf(incidentId: string) {
    setError(null);
    try {
      const blob = await reportsApi.downloadPdf(incidentId);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `shadowtrace-incident-${incidentId.slice(0, 8)}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setNotice("Sanitized ReportLab PDF brief generated and downloaded.");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "PDF generation failed.");
    }
  }

  async function handleDownloadWorkspacePdf() {
    setError(null);
    try {
      const blob = await reportsApi.downloadWorkspacePdf();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "shadowtrace-workspace-posture.pdf";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setNotice("Executive Workspace Security Posture PDF generated and downloaded.");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Workspace PDF generation failed.");
    }
  }

  async function handleLinkIoc() {
    if (!canWrite || !selected || !linkIocId) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const updated = await incidentsApi.linkIocs(
        selected.id,
        [linkIocId],
        linkReason.trim() || "Linked during analyst investigation",
      );
      setSelected(updated);
      setLinkIocId("");
      setLinkReason("");
      setNotice("Threat indicator linked to incident.");
      await loadIncidents();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to link IOC.");
    } finally {
      setBusy(false);
    }
  }

  async function handleUnlinkIoc(indicatorId: string) {
    if (!canWrite || !selected) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const updated = await incidentsApi.unlinkIoc(selected.id, indicatorId);
      setSelected(updated);
      setNotice("Threat indicator unlinked from incident.");
      await loadIncidents();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to unlink IOC.");
    } finally {
      setBusy(false);
    }
  }

  async function handleAddRecommendation() {
    if (!canWrite || !selected || !newRec.trim()) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const next = [...selected.recommendations, newRec.trim()];
      const updated = await incidentsApi.update(selected.id, { recommendations: next });
      setSelected(updated);
      setNewRec("");
      setNotice("Remediation checklist updated.");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to update recommendations.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-8">
      {/* Masthead */}
      <section className="space-y-5 border-b border-slate-800/80 pb-7">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
          <div className="space-y-2">
            <div className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.18em] text-orange-300">
              <span className="h-1.5 w-1.5 rounded-full bg-orange-400" />
              <span>ReportLab Sanitized PDF & Case Triage</span>
            </div>
            <TextReveal
              as="h2"
              text="Incident Reports & PDF Export"
              accent="ember"
              variant="slide-right"
              className="font-[var(--font-display)] text-2xl font-bold tracking-tight sm:text-3xl"
            />
            <p className="max-w-2xl text-xs leading-relaxed text-slate-400">
              Triage correlated or manual security incidents, link IOC lineage, update containment
              status, and export audit-logged PDF briefs.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={incidents.length === 0}
              onClick={() =>
                downloadCsvFile(
                  "shadowtrace-incidents.csv",
                  ["ID", "Title", "Severity", "Status", "Risk Score", "Linked IOCs", "Created At"],
                  incidents.map((inc) => [
                    inc.id,
                    inc.title,
                    inc.severity,
                    inc.status,
                    inc.risk_score,
                    inc.linked_ioc_count,
                    inc.created_at,
                  ]),
                )
              }
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-slate-800 bg-[#0c111a] px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-cyan-400/40 hover:text-cyan-200 disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5 text-cyan-400" />
              <span>Export CSV</span>
            </button>
            <button
              type="button"
              onClick={() => void handleDownloadWorkspacePdf()}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-2 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/20"
            >
              <Download className="h-3.5 w-3.5" />
              <span>Executive PDF</span>
            </button>
            {canWrite ? (
              <button
                type="button"
                onClick={() => setShowCreate((p) => !p)}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-bold text-slate-950 transition hover:bg-emerald-400"
              >
                <Plus className="h-4 w-4" />
                <span>New Incident</span>
              </button>
            ) : null}
          </div>
        </div>

        <AnimatePresence>
          {showCreate && canWrite ? (
            <motion.form
              initial={prefersReduced ? false : { opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: "auto" }}
              exit={{ opacity: 0, height: 0 }}
              transition={{ duration: 0.22 }}
              onSubmit={(e) => void handleCreateIncident(e)}
              className="grid gap-3 overflow-hidden rounded-xl border border-slate-800 bg-[#070b12] p-4 sm:grid-cols-2"
            >
              <input
                type="text"
                required
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                placeholder="Incident title (min 4 chars)"
                className="rounded-lg border border-slate-800 bg-[#0c111a] px-3 py-2 text-xs text-slate-100"
              />
              <div className="flex gap-2">
                <select
                  aria-label="New incident severity"
                  value={newSeverity}
                  onChange={(e) => setNewSeverity(e.target.value as SeverityLevel)}
                  className="flex-1 rounded-lg border border-slate-800 bg-[#0c111a] px-3 py-2 text-xs text-slate-100"
                >
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                  <option value="critical">Critical</option>
                </select>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={newRisk}
                  onChange={(e) => setNewRisk(Number(e.target.value))}
                  className="w-24 rounded-lg border border-slate-800 bg-[#0c111a] px-3 py-2 text-xs text-slate-100"
                />
              </div>
              <textarea
                rows={3}
                required
                value={newDesc}
                onChange={(e) => setNewDesc(e.target.value)}
                placeholder="Detailed incident findings and scope (min 8 chars)..."
                className="rounded-lg border border-slate-800 bg-[#0c111a] p-3 text-xs text-slate-100 sm:col-span-2"
              />
              <div className="flex justify-end sm:col-span-2">
                <button
                  type="submit"
                  disabled={busy}
                  className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-bold text-slate-950"
                >
                  Create Incident
                </button>
              </div>
            </motion.form>
          ) : null}
        </AnimatePresence>
      </section>

      {notice ? <StatusBanner variant="success" title="Incident Operations" description={notice} /> : null}
      {error ? <StatusBanner variant="error" title="Incident Report Notice" description={error} /> : null}

      <div className="grid gap-6 lg:grid-cols-12 lg:items-start">
        {/* Left Incident Queue */}
        <div className="st-panel min-w-0 rounded-xl p-5 lg:col-span-7">
          <div className="flex flex-col gap-3 border-b border-slate-800/80 pb-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                Security Incidents ({totalItems})
              </h3>
              <div className="flex flex-wrap gap-2 text-xs">
                <select
                  aria-label="Sort incidents by"
                  value={sortBy}
                  onChange={(e) => {
                    setSortBy(e.target.value as "created_at" | "risk_score" | "severity");
                    setPage(1);
                  }}
                  className="rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 text-slate-200"
                >
                  <option value="created_at">Sort: Newest</option>
                  <option value="risk_score">Sort: Risk Score</option>
                  <option value="severity">Sort: Severity</option>
                </select>
                <button
                  type="button"
                  onClick={() => {
                    setSortDir((prev) => (prev === "desc" ? "asc" : "desc"));
                    setPage(1);
                  }}
                  className="rounded-lg border border-slate-800 bg-[#06090f] px-2 py-1.5 font-mono text-slate-200 transition hover:border-cyan-400/40"
                >
                  {sortDir === "desc" ? "DESC" : "ASC"}
                </button>
                <select
                  aria-label="Filter incidents by status"
                  value={statusFilter}
                  onChange={(e) => {
                    setStatusFilter(e.target.value as IncidentStatus | "");
                    setPage(1);
                  }}
                  className="rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 text-slate-200"
                >
                  <option value="">All Statuses</option>
                  <option value="open">Open</option>
                  <option value="investigating">Investigating</option>
                  <option value="mitigated">Mitigated</option>
                  <option value="closed">Closed</option>
                </select>
                <select
                  aria-label="Filter incidents by severity"
                  value={severityFilter}
                  onChange={(e) => {
                    setSeverityFilter(e.target.value as SeverityLevel | "");
                    setPage(1);
                  }}
                  className="rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 text-slate-200"
                >
                  <option value="">All Severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <div className="relative min-w-[200px] flex-1">
                <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-500" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    setPage(1);
                  }}
                  placeholder="Search incidents by title or description..."
                  className="w-full rounded-lg border border-slate-800 bg-[#06090f] py-1.5 pr-3 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400/50 focus:outline-none"
                />
              </div>
              <input
                type="date"
                aria-label="Filter incidents from date"
                value={dateFrom}
                onChange={(e) => {
                  setDateFrom(e.target.value);
                  setPage(1);
                }}
                className="rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 font-mono text-[11px] text-slate-200"
              />
              <input
                type="date"
                aria-label="Filter incidents to date"
                value={dateTo}
                onChange={(e) => {
                  setDateTo(e.target.value);
                  setPage(1);
                }}
                className="rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 font-mono text-[11px] text-slate-200"
              />
            </div>
          </div>

          <div className="mt-4 max-h-[520px] space-y-2.5 overflow-y-auto pr-1">
            {loading ? (
              <SkeletonTable rows={4} />
            ) : incidents.length === 0 ? (
              <div className="rounded-lg border border-slate-800/80 bg-[#06090f] p-5 text-xs text-slate-400">
                No security incidents recorded yet. High-risk URL, file, email, or login detections
                automatically correlate into incidents here.
              </div>
            ) : (
              incidents.map((inc) => {
                const isSelected = selected?.id === inc.id;
                return (
                  <div
                    key={inc.id}
                    className={cn(
                      "flex flex-col gap-3 rounded-lg border border-l-2 p-3.5 transition sm:flex-row sm:items-center sm:justify-between",
                      inc.severity === "critical" || inc.severity === "high"
                        ? "border-l-rose-400"
                        : inc.severity === "medium"
                          ? "border-l-orange-400"
                          : "border-l-slate-600",
                      isSelected
                        ? "border-cyan-400/50 bg-cyan-500/6"
                        : "border-slate-800/80 bg-[#06090f] hover:border-slate-700",
                    )}
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge tone={SEVERITY_TONE[inc.severity]}>{inc.severity}</Badge>
                        <Badge tone={STATUS_TONE[inc.status]}>{inc.status}</Badge>
                        <span className="font-mono text-[11px] text-slate-400">
                          Risk {inc.risk_score}/100 · {inc.linked_ioc_count} IOC(s)
                        </span>
                      </div>
                      <p className="truncate text-xs font-semibold text-slate-100">{inc.title}</p>
                      <p className="line-clamp-1 text-[11px] text-slate-400">{inc.description}</p>
                    </div>

                    <div className="flex shrink-0 items-center gap-2">
                      <button
                        type="button"
                        onClick={() => void handleInspect(inc.id)}
                        className="rounded-md border border-slate-800 bg-[#0c111a] px-2.5 py-1.5 text-[11px] font-medium text-cyan-300 transition hover:border-cyan-400/40"
                      >
                        Details
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDownloadPdf(inc.id)}
                        className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1.5 text-[11px] font-medium text-emerald-300 transition hover:bg-emerald-500/20"
                      >
                        <Download className="h-3 w-3" />
                        <span>PDF</span>
                      </button>
                    </div>
                  </div>
                );
              })
            )}
          </div>

          {totalPages > 1 ? (
            <div className="mt-4 flex items-center justify-between border-t border-slate-800/80 pt-3 text-xs text-slate-400">
              <span>
                Page {page} of {totalPages} ({totalItems} incidents)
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

        {/* Right Sticky Dossier Brief */}
        <Card
          elevated
          accentTop="orange"
          glow="orange"
          className="min-w-0 lg:sticky lg:top-24 lg:col-span-5"
        >
          <div className="flex items-center gap-2 border-b border-slate-800/80 pb-3">
            <FileText className="h-4 w-4 text-orange-300" />
            <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
              Investigation Brief
            </h3>
          </div>

          {!selected ? (
              <motion.div
                key="empty-brief"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                className="mt-4 rounded-lg border border-slate-800/80 bg-[#06090f] p-5 text-xs text-slate-400"
              >
                Select an incident to inspect linked IOCs, evidence, triage controls, and PDF
                export.
              </motion.div>
            ) : (
              <motion.div
                key={selected.id}
                initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.22, ease: [0.22, 1, 0.36, 1] }}
                className="mt-4 space-y-4 text-xs"
              >
                <div>
                  <div className="flex flex-wrap items-center justify-between gap-1.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone={SEVERITY_TONE[selected.severity]}>{selected.severity}</Badge>
                      <Badge tone={STATUS_TONE[selected.status]}>{selected.status}</Badge>
                      <span className="font-mono text-slate-400">
                        Score {selected.risk_score}/100
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() =>
                          bookmarkEvidence({
                            entityType: "incident",
                            entityId: selected.id,
                            title: selected.title,
                            subtitle: `Status ${selected.status} · Risk ${selected.risk_score}/100 · ${selected.linked_iocs.length} IOC(s)`,
                            severityOrVerdict: selected.severity,
                          })
                        }
                        className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-[#06090f] px-2.5 py-0.5 text-[11px] font-medium text-cyan-300 hover:border-cyan-400/40"
                      >
                        {isBookmarked("incident", selected.id) ? (
                          <BookmarkCheck className="h-3 w-3" />
                        ) : (
                          <Bookmark className="h-3 w-3" />
                        )}
                        <span>
                          {isBookmarked("incident", selected.id) ? "Bookmarked" : "Bookmark"}
                        </span>
                      </button>
                      {onAskAi ? (
                        <button
                          type="button"
                          onClick={() => onAskAi(selected.id)}
                          className="inline-flex items-center gap-1 rounded-md border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-0.5 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/20"
                        >
                          <Bot className="h-3 w-3" />
                          <span>Ask AI</span>
                        </button>
                      ) : null}
                    </div>
                  </div>
                  <p className="mt-2.5 font-[var(--font-display)] text-sm font-bold text-slate-100">
                    {selected.title}
                  </p>
                  <p className="mt-1 leading-relaxed text-slate-300">{selected.description}</p>
                </div>

                {canWrite ? (
                  <div className="space-y-1.5 border-t border-slate-800/80 pt-3">
                    <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Update Triage Status
                    </p>
                    <div className="flex flex-wrap gap-1.5">
                      {(["open", "investigating", "mitigated", "closed"] as const).map((st) => (
                        <button
                          key={st}
                          type="button"
                          disabled={busy || selected.status === st}
                          onClick={() => void handleUpdateStatus(selected.id, st)}
                          className={cn(
                            "rounded-md border px-2.5 py-1 text-[11px] capitalize transition disabled:opacity-40",
                            selected.status === st
                              ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-300"
                              : "border-slate-800 bg-[#06090f] text-slate-300 hover:border-emerald-500/40",
                          )}
                        >
                          {st}
                        </button>
                      ))}
                    </div>
                  </div>
                ) : null}

                <div className="border-t border-slate-800/80 pt-3">
                  <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    Linked Threat Indicators ({selected.linked_iocs.length})
                  </p>
                  {selected.linked_iocs.length === 0 ? (
                    <p className="mt-1 text-slate-400">No linked IOCs attached.</p>
                  ) : (
                    <ul className="mt-2 space-y-1.5">
                      {selected.linked_iocs.map((ioc) => (
                        <li
                          key={ioc.indicator_id}
                          className="rounded-md border border-slate-800 bg-[#06090f] p-2.5"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="truncate font-mono text-[11px] text-cyan-300">
                              [{ioc.ioc_type.toUpperCase()}] {ioc.ioc_value}
                            </span>
                            <div className="flex shrink-0 items-center gap-1">
                              <ShieldAlert className="h-3.5 w-3.5 text-orange-400" />
                              {canWrite ? (
                                <button
                                  type="button"
                                  disabled={busy}
                                  onClick={() => void handleUnlinkIoc(ioc.indicator_id)}
                                  title="Unlink IOC"
                                  className="rounded p-0.5 text-slate-400 hover:text-rose-300"
                                >
                                  <X className="h-3.5 w-3.5" />
                                </button>
                              ) : null}
                            </div>
                          </div>
                          <p className="mt-0.5 text-[10px] text-slate-400">{ioc.link_reason}</p>
                        </li>
                      ))}
                    </ul>
                  )}

                  {canWrite && workspaceIocs.length > 0 ? (
                    <div className="mt-2.5 space-y-1.5 rounded-lg border border-slate-800/80 bg-[#06090f] p-2.5">
                      <select
                        aria-label="Select IOC to link"
                        value={linkIocId}
                        onChange={(e) => setLinkIocId(e.target.value)}
                        className="w-full rounded-md border border-slate-800 bg-[#0c111a] px-2 py-1 text-[11px] text-slate-200"
                      >
                        <option value="">Attach existing workspace IOC...</option>
                        {workspaceIocs
                          .filter(
                            (ind) =>
                              !selected.linked_iocs.some((l) => l.indicator_id === ind.id),
                          )
                          .map((ind) => (
                            <option key={ind.id} value={ind.id}>
                              [{ind.ioc_type.toUpperCase()}] {ind.ioc_value.slice(0, 48)}
                            </option>
                          ))}
                      </select>
                      {linkIocId ? (
                        <div className="flex gap-1.5">
                          <input
                            type="text"
                            value={linkReason}
                            onChange={(e) => setLinkReason(e.target.value)}
                            placeholder="Correlation reason..."
                            className="flex-1 rounded-md border border-slate-800 bg-[#0c111a] px-2 py-1 text-[11px] text-slate-200"
                          />
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleLinkIoc()}
                            className="inline-flex items-center gap-1 rounded-md bg-cyan-400 px-2.5 py-1 text-[11px] font-bold text-slate-950"
                          >
                            <Link2 className="h-3 w-3" />
                            <span>Link</span>
                          </button>
                        </div>
                      ) : null}
                    </div>
                  ) : null}
                </div>

                <div className="border-t border-slate-800/80 pt-3">
                  <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-emerald-400">
                    Remediation Checklist
                  </p>
                  <ul className="mt-1.5 list-disc space-y-1 pl-4 text-[11px] text-slate-300">
                    {selected.recommendations.map((rec) => (
                      <li key={rec}>{rec}</li>
                    ))}
                  </ul>
                  {canWrite ? (
                    <div className="mt-2.5 flex gap-1.5">
                      <input
                        type="text"
                        value={newRec}
                        onChange={(e) => setNewRec(e.target.value)}
                        placeholder="Add remediation step..."
                        className="flex-1 rounded-md border border-slate-800 bg-[#06090f] px-2.5 py-1 text-[11px] text-slate-200"
                      />
                      <button
                        type="button"
                        disabled={busy || !newRec.trim()}
                        onClick={() => void handleAddRecommendation()}
                        className="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-medium text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-40"
                      >
                        Add Step
                      </button>
                    </div>
                  ) : null}
                </div>

                <button
                  type="button"
                  onClick={() => void handleDownloadPdf(selected.id)}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-500 px-4 py-2.5 text-xs font-bold text-slate-950 transition hover:bg-emerald-400"
                >
                  <Download className="h-4 w-4" />
                  <span>Download ReportLab PDF Brief</span>
                </button>
              </motion.div>
            )}
        </Card>
      </div>
    </div>
  );
}
