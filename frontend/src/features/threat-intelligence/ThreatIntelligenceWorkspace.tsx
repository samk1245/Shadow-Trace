import {
  Bookmark,
  BookmarkCheck,
  CheckCircle2,
  Download,
  FileUp,
  GitMerge,
  Plus,
  Radar,
  Search,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";
import { SkeletonTable } from "../../components/ui/MotionPrimitives";
import { StatusBanner } from "../../components/ui/StatusBanner";
import { ApiClientError, threatsApi } from "../../lib/api";
import { useEvidenceVault } from "../../lib/investigationStore";
import type { RoleName } from "../../types/auth";
import type {
  IocType,
  SeverityLevel,
  ThreatGraphResponse,
  ThreatIndicatorItem,
  ThreatLookupResponse,
} from "../../types/intelligence";
import { ThreatGraphCanvas } from "./ThreatGraphCanvas";

interface ThreatIntelligenceWorkspaceProps {
  activeRole: RoleName;
  workspaceId?: string;
  prefillLookup?: { query: string; nonce: number } | null;
}

const SEVERITY_TONE: Record<SeverityLevel, "neutral" | "amber" | "red"> = {
  low: "neutral",
  medium: "amber",
  high: "red",
  critical: "red",
};

function triggerDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function ThreatIntelligenceWorkspace({
  activeRole,
  workspaceId = "",
  prefillLookup,
}: ThreatIntelligenceWorkspaceProps) {
  const { bookmarkEvidence, isBookmarked } = useEvidenceVault(workspaceId);
  const [items, setItems] = useState<ThreatIndicatorItem[]>([]);
  const [graph, setGraph] = useState<ThreatGraphResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [query, setQuery] = useState("");
  const [iocType, setIocType] = useState<IocType | "">("");
  const [severity, setSeverity] = useState<SeverityLevel | "">("");
  const [confirmedOnly, setConfirmedOnly] = useState(false);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(0);
  const [totalItems, setTotalItems] = useState(0);

  // Manual IOC modal/panel state
  const [showAddForm, setShowAddForm] = useState(false);
  const [newType, setNewType] = useState<IocType>("domain");
  const [newValue, setNewValue] = useState("");
  const [newCategory, setNewCategory] = useState("phishing_infrastructure");
  const [newSeverity, setNewSeverity] = useState<SeverityLevel>("high");
  const [newTags, setNewTags] = useState("manual, triage");
  const [newNotes, setNewNotes] = useState("");
  const [newConfirmed, setNewConfirmed] = useState(false);
  const [busyAction, setBusyAction] = useState(false);

  // Bulk Import panel state
  const [showImportForm, setShowImportForm] = useState(false);
  const [bulkLines, setBulkLines] = useState("");
  const [bulkSeverity, setBulkSeverity] = useState<SeverityLevel>("high");
  const [bulkCategory, setBulkCategory] = useState("imported_intel");
  const [bulkConfirmed, setBulkConfirmed] = useState(false);

  // Cross-Module Pivot Lookup state
  const [lookupInput, setLookupInput] = useState("");
  const [lookupResult, setLookupResult] = useState<ThreatLookupResponse | null>(null);
  const [lookupBusy, setLookupBusy] = useState(false);

  const canWrite = activeRole !== "viewer";
  const canDelete = activeRole === "owner" || activeRole === "admin";

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [iocRes, graphRes] = await Promise.all([
        threatsApi.list({
          page,
          pageSize: 12,
          q: query,
          iocType,
          severity,
          confirmedOnly,
        }),
        threatsApi.getGraph(),
      ]);
      setItems(iocRes.items);
      setTotalPages(iocRes.pagination.total_pages);
      setTotalItems(iocRes.pagination.total_items);
      setGraph(graphRes);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load Threat Intelligence.");
    } finally {
      setLoading(false);
    }
  }, [confirmedOnly, iocType, page, query, severity]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const runLookup = useCallback(async (target: string) => {
    const trimmed = target.trim();
    if (trimmed.length < 2) {
      return;
    }
    setLookupInput(trimmed);
    setLookupBusy(true);
    setError(null);
    try {
      const res = await threatsApi.lookup(trimmed, 10);
      setLookupResult(res);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Threat pivot lookup failed.");
    } finally {
      setLookupBusy(false);
    }
  }, []);

  useEffect(() => {
    if (prefillLookup?.query) {
      void runLookup(prefillLookup.query);
    }
  }, [prefillLookup, runLookup]);

  async function handleCorrelate() {
    if (!canWrite) {
      return;
    }
    setBusyAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await threatsApi.correlate();
      setNotice(
        `Correlation complete: ${res.incidents_created} incident(s) created, ${res.incidents_updated} updated, ${res.links_created} IOC link(s) added. Workspace posture: ${res.posture_score}/100.`,
      );
      await loadData();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Correlation failed.");
    } finally {
      setBusyAction(false);
    }
  }

  async function handleCreateIoc(event: FormEvent) {
    event.preventDefault();
    if (!canWrite || !newValue.trim()) {
      return;
    }
    setBusyAction(true);
    setError(null);
    try {
      await threatsApi.create({
        ioc_type: newType,
        ioc_value: newValue.trim(),
        category: newCategory.trim() || "manual_indicator",
        severity: newSeverity,
        confidence: newConfirmed ? 0.95 : 0.75,
        is_confirmed_malicious: newConfirmed,
        tags: newTags
          .split(",")
          .map((t) => t.trim())
          .filter(Boolean),
        notes: newNotes.trim() || undefined,
      });
      setNewValue("");
      setNewNotes("");
      setShowAddForm(false);
      setNotice("Threat indicator added to workspace IOC registry.");
      await loadData();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to save indicator.");
    } finally {
      setBusyAction(false);
    }
  }

  async function handleToggleConfirmed(item: ThreatIndicatorItem) {
    if (!canWrite) {
      return;
    }
    try {
      await threatsApi.update(item.id, {
        is_confirmed_malicious: !item.is_confirmed_malicious,
      });
      await loadData();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to update IOC status.");
    }
  }

  async function handleDelete(id: string) {
    if (!canDelete) {
      return;
    }
    try {
      await threatsApi.remove(id);
      await loadData();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to delete indicator.");
    }
  }

  async function handleSeverityChange(item: ThreatIndicatorItem, nextSeverity: SeverityLevel) {
    if (!canWrite || item.severity === nextSeverity) {
      return;
    }
    try {
      await threatsApi.update(item.id, { severity: nextSeverity });
      await loadData();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to update severity.");
    }
  }

  async function handleBulkImport(event: FormEvent) {
    event.preventDefault();
    if (!canWrite || !bulkLines.trim()) {
      return;
    }
    setBusyAction(true);
    setError(null);
    setNotice(null);
    try {
      const res = await threatsApi.importBulk({
        raw_lines: bulkLines,
        default_category: bulkCategory.trim() || "imported_intel",
        default_severity: bulkSeverity,
        is_confirmed_malicious: bulkConfirmed,
        tags: ["imported"],
        run_correlation: true,
      });
      setBulkLines("");
      setShowImportForm(false);
      setNotice(
        `Bulk import complete: ${res.imported_count} indicator(s) ingested (${res.skipped_count} invalid skipped).`,
      );
      await loadData();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Bulk IOC import failed.");
    } finally {
      setBusyAction(false);
    }
  }

  async function handleExport(format: "csv" | "json") {
    try {
      const blob = await threatsApi.exportBlob({
        format,
        q: query,
        iocType,
        severity,
        confirmedOnly,
      });
      triggerDownload(blob, `shadowtrace-iocs.${format}`);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to export IOCs.");
    }
  }

  return (
    <div className="space-y-6">
      <Card elevated>
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="emerald">Phase 7 Active</Badge>
              <Badge tone="blue">{totalItems} Workspace IOCs</Badge>
            </div>
            <h2 className="mt-2 font-[var(--font-display)] text-2xl font-semibold tracking-tight text-slate-50">
              Threat Intelligence & IOC Center
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Centralizes correlated URLs, SHA-256 hashes, phishing senders, and anomalous login
              IPs with provenance separation, 3D relationship topology, and sanitized exports.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {canWrite ? (
              <>
                <button
                  type="button"
                  disabled={busyAction}
                  onClick={() => void handleCorrelate()}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-sky-500/40 bg-sky-500/10 px-3.5 py-2 text-xs font-semibold text-sky-300 transition hover:bg-sky-500/20 disabled:opacity-50"
                >
                  <GitMerge className="h-3.5 w-3.5" />
                  <span>Run Correlation</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setShowAddForm((prev) => !prev);
                    setShowImportForm(false);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400"
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>Add IOC</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setShowImportForm((prev) => !prev);
                    setShowAddForm(false);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/20"
                >
                  <FileUp className="h-3.5 w-3.5" />
                  <span>Bulk Import</span>
                </button>
              </>
            ) : null}

            <button
              type="button"
              onClick={() => void handleExport("csv")}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-800 bg-[#06070a] px-3 py-2 text-xs font-medium text-slate-200 hover:border-slate-700"
            >
              <Download className="h-3.5 w-3.5" />
              <span>Export CSV</span>
            </button>
            <button
              type="button"
              onClick={() => void handleExport("json")}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-800 bg-[#06070a] px-3 py-2 text-xs font-medium text-slate-200 hover:border-slate-700"
            >
              <Download className="h-3.5 w-3.5" />
              <span>JSON</span>
            </button>
          </div>
        </div>

        {showAddForm && canWrite ? (
          <form
            onSubmit={(e) => void handleCreateIoc(e)}
            className="mt-5 grid gap-3 rounded-2xl border border-slate-800 bg-[#06070a] p-4 sm:grid-cols-2 lg:grid-cols-4"
          >
            <select
              aria-label="IOC Type"
              value={newType}
              onChange={(e) => setNewType(e.target.value as IocType)}
              className="rounded-xl border border-slate-800 bg-[#0d1017] px-3 py-2 text-xs text-slate-100"
            >
              <option value="domain">Domain</option>
              <option value="url">URL</option>
              <option value="ip">IP Address</option>
              <option value="sha256">SHA-256 Hash</option>
              <option value="email">Email Address</option>
            </select>

            <input
              type="text"
              required
              value={newValue}
              onChange={(e) => setNewValue(e.target.value)}
              placeholder="Indicator value (e.g. evil-domain.tk)"
              className="rounded-xl border border-slate-800 bg-[#0d1017] px-3 py-2 font-mono text-xs text-slate-100 lg:col-span-2"
            />

            <select
              aria-label="IOC Severity"
              value={newSeverity}
              onChange={(e) => setNewSeverity(e.target.value as SeverityLevel)}
              className="rounded-xl border border-slate-800 bg-[#0d1017] px-3 py-2 text-xs text-slate-100"
            >
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>

            <input
              type="text"
              value={newCategory}
              onChange={(e) => setNewCategory(e.target.value)}
              placeholder="Category"
              className="rounded-xl border border-slate-800 bg-[#0d1017] px-3 py-2 text-xs text-slate-100"
            />

            <input
              type="text"
              value={newTags}
              onChange={(e) => setNewTags(e.target.value)}
              placeholder="Tags (comma-separated)"
              className="rounded-xl border border-slate-800 bg-[#0d1017] px-3 py-2 text-xs text-slate-100"
            />

            <input
              type="text"
              value={newNotes}
              onChange={(e) => setNewNotes(e.target.value)}
              placeholder="Analyst notes (optional)"
              className="rounded-xl border border-slate-800 bg-[#0d1017] px-3 py-2 text-xs text-slate-100"
            />

            <div className="flex items-center justify-between gap-2">
              <label className="inline-flex items-center gap-1.5 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={newConfirmed}
                  onChange={(e) => setNewConfirmed(e.target.checked)}
                />
                <span>Confirmed</span>
              </label>
              <button
                type="submit"
                disabled={busyAction}
                className="rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
              >
                Save IOC
              </button>
            </div>
          </form>
        ) : null}

        {showImportForm && canWrite ? (
          <form
            onSubmit={(e) => void handleBulkImport(e)}
            className="mt-5 space-y-3 rounded-2xl border border-slate-800 bg-[#06070a] p-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs font-semibold text-slate-200">
                Bulk Import Mixed IOCs (Auto-classifies IP, Domain, URL, Email, SHA-256)
              </p>
              <button
                type="button"
                onClick={() =>
                  setBulkLines(
                    "185.220.101.45\nevil-relay.tk\nhttps://login.verify-account.tk/auth\nalerts@mail-verify-portal.tk",
                  )
                }
                className="rounded-lg border border-slate-800 px-2.5 py-1 font-mono text-[11px] text-sky-300 hover:border-sky-500/40"
              >
                Load Sample Feed
              </button>
            </div>
            <textarea
              rows={4}
              required
              value={bulkLines}
              onChange={(e) => setBulkLines(e.target.value)}
              placeholder="Paste IPs, domains, URLs, emails, or SHA-256 hashes (one per line or comma-separated)..."
              className="w-full rounded-xl border border-slate-800 bg-[#0d1017] p-3 font-mono text-xs text-slate-100"
            />
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  value={bulkCategory}
                  onChange={(e) => setBulkCategory(e.target.value)}
                  placeholder="Category"
                  className="rounded-xl border border-slate-800 bg-[#0d1017] px-3 py-1.5 text-slate-100"
                />
                <select
                  aria-label="Bulk import default severity"
                  value={bulkSeverity}
                  onChange={(e) => setBulkSeverity(e.target.value as SeverityLevel)}
                  className="rounded-xl border border-slate-800 bg-[#0d1017] px-3 py-1.5 text-slate-100"
                >
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                  <option value="critical">Critical</option>
                </select>
                <label className="inline-flex items-center gap-1.5 text-slate-300">
                  <input
                    type="checkbox"
                    checked={bulkConfirmed}
                    onChange={(e) => setBulkConfirmed(e.target.checked)}
                  />
                  <span>Confirmed Malicious</span>
                </label>
              </div>
              <button
                type="submit"
                disabled={busyAction || !bulkLines.trim()}
                className="rounded-xl bg-emerald-500 px-4 py-1.5 font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
              >
                Import IOCs
              </button>
            </div>
          </form>
        ) : null}
      </Card>

      {notice ? <StatusBanner variant="success" title="Threat Correlation" description={notice} /> : null}
      {error ? <StatusBanner variant="error" title="Threat Intel Notice" description={error} /> : null}

      {/* Cross-Module Investigation Pivot */}
      <Card>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
              Cross-Module Threat Pivot Lookup
            </h3>
            <p className="text-xs text-slate-400">
              Search any domain, IP, URL, email, or SHA-256 across URL, File, Email, Login, IOC,
              and Incident telemetry simultaneously.
            </p>
          </div>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void runLookup(lookupInput);
            }}
            className="flex gap-2"
          >
            <input
              type="text"
              value={lookupInput}
              onChange={(e) => setLookupInput(e.target.value)}
              placeholder="e.g. verify-account.tk or 185.220.101.45"
              aria-label="Cross-module lookup query"
              className="w-60 rounded-xl border border-slate-800 bg-[#06070a] px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={lookupBusy || lookupInput.trim().length < 2}
              className="inline-flex items-center gap-1 rounded-xl bg-sky-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
            >
              <Search className="h-3.5 w-3.5" />
              <span>{lookupBusy ? "Searching..." : "Run Lookup"}</span>
            </button>
          </form>
        </div>

        {lookupResult ? (
          <div className="mt-4 space-y-2 border-t border-slate-800/80 pt-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-slate-300">
                Pivot &ldquo;{lookupResult.query}&rdquo; · {lookupResult.total_matches} match(es)
              </span>
              <div className="flex flex-wrap gap-1.5">
                {Object.entries(lookupResult.matches_by_module).map(([mod, cnt]) =>
                  cnt > 0 ? (
                    <Badge key={mod} tone="blue">
                      {mod}: {cnt}
                    </Badge>
                  ) : null,
                )}
              </div>
            </div>
            {lookupResult.matches.length === 0 ? (
              <p className="text-slate-400">No cross-module sightings found for this query.</p>
            ) : (
              <div className="grid gap-2 sm:grid-cols-2">
                {lookupResult.matches.slice(0, 8).map((m) => (
                  <div
                    key={`${m.module}-${m.record_id}-${m.title}`}
                    className="rounded-xl border border-slate-800 bg-[#06070a] p-2.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <Badge tone="emerald">{m.module.toUpperCase()}</Badge>
                      <Badge tone="amber">{m.severity_or_verdict}</Badge>
                    </div>
                    <p className="mt-1 truncate font-mono text-[11px] font-medium text-slate-100">
                      {m.title}
                    </p>
                    <p className="truncate text-[10px] text-slate-400">{m.subtitle}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        ) : null}
      </Card>

      {/* 3D Threat Topology */}
      <Card>
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Radar className="h-4 w-4 text-emerald-400" />
            <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
              Interactive 3D & 2D Threat Relationship Topology
            </h3>
          </div>
          <span className="font-mono text-[11px] text-slate-400">Three.js WebGL / SVG</span>
        </div>
        <ThreatGraphCanvas graph={graph} onInspectNode={(q) => void runLookup(q)} />
      </Card>

      {/* Filter & IOC Table */}
      <Card>
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-slate-500" />
            <input
              type="text"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(1);
              }}
              placeholder="Search IOC values, categories, or notes..."
              className="w-full rounded-xl border border-slate-800 bg-[#06070a] py-2 pr-3 pl-9 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              aria-label="Filter by IOC type"
              value={iocType}
              onChange={(e) => {
                setIocType(e.target.value as IocType | "");
                setPage(1);
              }}
              className="rounded-xl border border-slate-800 bg-[#06070a] px-3 py-2 text-slate-200"
            >
              <option value="">All Types</option>
              <option value="url">URL</option>
              <option value="domain">Domain</option>
              <option value="ip">IP</option>
              <option value="sha256">SHA-256</option>
              <option value="email">Email</option>
            </select>

            <select
              aria-label="Filter by IOC severity"
              value={severity}
              onChange={(e) => {
                setSeverity(e.target.value as SeverityLevel | "");
                setPage(1);
              }}
              className="rounded-xl border border-slate-800 bg-[#06070a] px-3 py-2 text-slate-200"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>

            <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-slate-800 bg-[#06070a] px-3 py-2 text-slate-300">
              <input
                type="checkbox"
                checked={confirmedOnly}
                onChange={(e) => {
                  setConfirmedOnly(e.target.checked);
                  setPage(1);
                }}
              />
              <span>Confirmed Only</span>
            </label>
          </div>
        </div>

        <div className="st-table-scroll mt-4">
          {loading ? (
            <SkeletonTable rows={5} />
          ) : items.length === 0 ? (
            <p className="py-6 text-center text-xs text-slate-400">
              No threat indicators match the active filter.
            </p>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="st-sticky-thead border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="py-2 pr-3">Type</th>
                  <th className="py-2 pr-3">Indicator Value</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Provenance</th>
                  <th className="py-2 pr-3">Tags</th>
                  <th className="py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {items.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-900/40">
                    <td className="py-2.5 pr-3">
                      <Badge tone="neutral">{item.ioc_type.toUpperCase()}</Badge>
                    </td>
                    <td className="max-w-[280px] truncate py-2.5 pr-3 font-mono text-slate-100">
                      {item.ioc_value}
                    </td>
                    <td className="py-2.5 pr-3">
                      {canWrite ? (
                        <select
                          aria-label={`Severity for ${item.ioc_value}`}
                          value={item.severity}
                          onChange={(e) =>
                            void handleSeverityChange(item, e.target.value as SeverityLevel)
                          }
                          className="rounded-lg border border-slate-800 bg-[#06070a] px-2 py-0.5 text-[11px] text-slate-200"
                        >
                          <option value="low">low ({Math.round(item.confidence * 100)}%)</option>
                          <option value="medium">medium ({Math.round(item.confidence * 100)}%)</option>
                          <option value="high">high ({Math.round(item.confidence * 100)}%)</option>
                          <option value="critical">critical ({Math.round(item.confidence * 100)}%)</option>
                        </select>
                      ) : (
                        <Badge tone={SEVERITY_TONE[item.severity]}>
                          {item.severity} · {Math.round(item.confidence * 100)}%
                        </Badge>
                      )}
                    </td>
                    <td className="py-2.5 pr-3">
                      <Badge tone={item.is_confirmed_malicious ? "red" : "blue"}>
                        {item.is_confirmed_malicious ? "Confirmed" : item.source}
                      </Badge>
                    </td>
                    <td className="py-2.5 pr-3 text-[11px] text-slate-400">
                      {item.tags.slice(0, 3).join(", ") || "—"}
                    </td>
                    <td className="py-2.5 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() =>
                            bookmarkEvidence({
                              entityType: "ioc",
                              entityId: item.id,
                              title: `[${item.ioc_type.toUpperCase()}] ${item.ioc_value}`,
                              subtitle: `${item.category} · ${item.source}`,
                              severityOrVerdict: item.severity,
                            })
                          }
                          title="Bookmark IOC to Evidence Vault"
                          className="rounded-lg border border-slate-800 bg-[#06070a] p-1.5 text-cyan-300 hover:border-cyan-400/40"
                        >
                          {isBookmarked("ioc", item.id) ? (
                            <BookmarkCheck className="h-3.5 w-3.5" />
                          ) : (
                            <Bookmark className="h-3.5 w-3.5" />
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() => void runLookup(item.ioc_value)}
                          title="Pivot across workspace"
                          className="rounded-lg border border-slate-800 bg-[#06070a] p-1.5 text-sky-300 hover:border-sky-500/40"
                        >
                          <Search className="h-3.5 w-3.5" />
                        </button>
                        {canWrite ? (
                          <button
                            type="button"
                            onClick={() => void handleToggleConfirmed(item)}
                            title="Toggle confirmed malicious"
                            className="rounded-lg border border-slate-800 bg-[#06070a] p-1.5 text-slate-300 hover:border-emerald-500/40 hover:text-emerald-300"
                          >
                            <CheckCircle2 className="h-3.5 w-3.5" />
                          </button>
                        ) : null}
                        {canDelete ? (
                          <button
                            type="button"
                            onClick={() => void handleDelete(item.id)}
                            title="Delete IOC"
                            className="rounded-lg border border-slate-800 bg-[#06070a] p-1.5 text-slate-400 hover:border-rose-500/40 hover:text-rose-300"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        {totalPages > 1 ? (
          <div className="mt-4 flex items-center justify-end gap-2 text-xs">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => p - 1)}
              className="rounded-lg border border-slate-800 px-3 py-1 text-slate-300 disabled:opacity-40"
            >
              Previous
            </button>
            <span className="font-mono text-slate-400">
              Page {page} / {totalPages}
            </span>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => p + 1)}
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
