import {
  CheckCircle2,
  Download,
  GitMerge,
  Plus,
  Radar,
  Search,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";
import { StatusBanner } from "../../components/ui/StatusBanner";
import { ApiClientError, threatsApi } from "../../lib/api";
import type { RoleName } from "../../types/auth";
import type {
  IocType,
  SeverityLevel,
  ThreatGraphResponse,
  ThreatIndicatorItem,
} from "../../types/intelligence";
import { ThreatGraphCanvas } from "./ThreatGraphCanvas";

interface ThreatIntelligenceWorkspaceProps {
  activeRole: RoleName;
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

export function ThreatIntelligenceWorkspace({ activeRole }: ThreatIntelligenceWorkspaceProps) {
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
                  onClick={() => setShowAddForm((prev) => !prev)}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400"
                >
                  <Plus className="h-3.5 w-3.5" />
                  <span>Add IOC</span>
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
      </Card>

      {notice ? <StatusBanner variant="success" title="Threat Correlation" description={notice} /> : null}
      {error ? <StatusBanner variant="error" title="Threat Intel Notice" description={error} /> : null}

      {/* 3D Threat Topology */}
      <Card>
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Radar className="h-4 w-4 text-emerald-400" />
            <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
              Interactive 3D Threat Relationship Topology
            </h3>
          </div>
          <span className="font-mono text-[11px] text-slate-400">Three.js WebGL</span>
        </div>
        <ThreatGraphCanvas graph={graph} />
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

        <div className="mt-4 overflow-x-auto">
          {loading ? (
            <p className="py-4 text-xs text-slate-400">Loading IOC registry...</p>
          ) : items.length === 0 ? (
            <p className="py-6 text-center text-xs text-slate-400">
              No threat indicators match the active filter.
            </p>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-500">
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
                      <Badge tone={SEVERITY_TONE[item.severity]}>
                        {item.severity} · {Math.round(item.confidence * 100)}%
                      </Badge>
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
