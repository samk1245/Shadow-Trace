import { motion, useReducedMotion } from "framer-motion";
import { BookmarkCheck, Download, Search, StickyNote, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import {
  useEvidenceVault,
  type VaultEntityType,
  type VaultEvidenceItem,
} from "../../lib/investigationStore";
import type { NavSectionId } from "../../types/navigation";
import { Badge } from "../ui/Badge";
import { SlideOverPanel } from "../ui/MotionPrimitives";

interface EvidenceVaultDrawerProps {
  open: boolean;
  onClose: () => void;
  workspaceId: string;
  workspaceName: string;
  onNavigateSection: (section: NavSectionId) => void;
  onPivotLookup?: (query: string) => void;
}

const SECTION_BY_TYPE: Record<VaultEntityType, NavSectionId> = {
  url: "url-analyzer",
  file: "file-analyzer",
  email: "email-intelligence",
  login: "login-monitoring",
  ioc: "threat-intelligence",
  incident: "incident-reports",
};

export function EvidenceVaultDrawer({
  open,
  onClose,
  workspaceId,
  workspaceName,
  onNavigateSection,
  onPivotLookup,
}: EvidenceVaultDrawerProps) {
  const prefersReduced = useReducedMotion();
  const { items, updateNote, removeEvidence } = useEvidenceVault(workspaceId);
  const [filterType, setFilterType] = useState<VaultEntityType | "">("");
  const [query, setQuery] = useState("");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((item) => {
      if (filterType && item.entityType !== filterType) {
        return false;
      }
      if (
        q &&
        !item.title.toLowerCase().includes(q) &&
        !item.subtitle.toLowerCase().includes(q) &&
        !item.note.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [filterType, items, query]);

  function handleExportCaseNotes() {
    const payload = {
      workspace_id: workspaceId,
      workspace_name: workspaceName,
      exported_at: new Date().toISOString(),
      evidence_count: items.length,
      items,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `shadowtrace-evidence-vault-${workspaceId.slice(0, 8)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function handleInspect(item: VaultEvidenceItem) {
    onClose();
    if (onPivotLookup && (item.entityType === "ioc" || item.entityType === "url")) {
      onPivotLookup(item.title.replace(/^\[[A-Z0-9-]+\]\s*/, ""));
      return;
    }
    onNavigateSection(SECTION_BY_TYPE[item.entityType]);
  }

  return (
    <SlideOverPanel
      open={open}
      onClose={onClose}
      title="Evidence Management Vault"
      subtitle={`${workspaceName} · ${items.length} bookmarked evidence item(s) & analyst case notes`}
    >
      <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute top-2.5 left-3 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search evidence, hashes, domains, notes..."
              className="w-full rounded-lg border border-slate-800 bg-[#06090f] py-2 pr-3 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/50 focus:outline-none"
            />
          </div>

          <select
            aria-label="Filter evidence type"
            value={filterType}
            onChange={(e) => setFilterType(e.target.value as VaultEntityType | "")}
            className="rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-2 text-xs text-slate-200"
          >
            <option value="">All Types</option>
            <option value="url">URL</option>
            <option value="file">File</option>
            <option value="email">Email</option>
            <option value="login">Login Batch</option>
            <option value="ioc">IOC</option>
            <option value="incident">Incident</option>
          </select>

          {items.length > 0 ? (
            <button
              type="button"
              onClick={handleExportCaseNotes}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 text-xs font-medium text-emerald-300 transition hover:bg-emerald-500/20"
            >
              <Download className="h-3.5 w-3.5" />
              <span>Export JSON</span>
            </button>
          ) : null}
        </div>

        {filtered.length === 0 ? (
          <div className="rounded-xl border border-slate-800/80 bg-[#070a10] p-7 text-center text-xs text-slate-400">
            <BookmarkCheck className="mx-auto h-7 w-7 text-emerald-400/70" />
            <p className="mt-2 font-[var(--font-display)] font-medium text-slate-200">
              No bookmarked evidence yet
            </p>
            <p className="mt-1 leading-relaxed text-slate-400">
              Bookmark any real URL scan, file digest, email verdict, login batch, IOC, or
              incident inside a workspace to organize case evidence and analyst notes here.
            </p>
          </div>
        ) : (
          <div className="space-y-3">
            {filtered.map((item, idx) => (
              <motion.div
                key={item.id}
                initial={prefersReduced ? false : { opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.22, delay: Math.min(idx * 0.04, 0.25) }}
                className="rounded-xl border border-slate-800/80 border-l-2 border-l-cyan-400/70 bg-[#080c13] p-4 text-xs transition hover:border-slate-700"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone="cyan">{item.entityType.toUpperCase()}</Badge>
                      <Badge
                        tone={
                          item.severityOrVerdict.includes("malicious") ||
                          item.severityOrVerdict.includes("critical") ||
                          item.severityOrVerdict.includes("high")
                            ? "red"
                            : "amber"
                        }
                      >
                        {item.severityOrVerdict}
                      </Badge>
                      <span className="font-mono text-[10px] text-slate-500">
                        {new Date(item.bookmarkedAt).toLocaleString()}
                      </span>
                    </div>
                    <p className="truncate font-mono text-xs font-semibold text-slate-100">
                      {item.title}
                    </p>
                    <p className="truncate text-[11px] text-slate-400">{item.subtitle}</p>
                  </div>

                  <div className="flex shrink-0 items-center gap-1">
                    <button
                      type="button"
                      onClick={() => handleInspect(item)}
                      className="rounded-md border border-slate-800 bg-[#0c121c] px-2.5 py-1 text-[11px] font-medium text-cyan-300 transition hover:border-cyan-400/40"
                    >
                      Open
                    </button>
                    <button
                      type="button"
                      onClick={() => removeEvidence(item.id)}
                      aria-label={`Remove ${item.title}`}
                      className="rounded-md border border-slate-800 bg-[#0c121c] p-1.5 text-slate-400 transition hover:border-rose-500/40 hover:text-rose-300"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                <div className="mt-3 border-t border-slate-800/70 pt-3">
                  <label className="mb-1 flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    <StickyNote className="h-3 w-3 text-emerald-400" />
                    <span>Investigation Note</span>
                  </label>
                  <textarea
                    rows={2}
                    value={item.note}
                    onChange={(e) => updateNote(item.id, e.target.value)}
                    placeholder="Record analyst observations, containment tracking, or triage notes..."
                    className="w-full rounded-lg border border-slate-800/90 bg-[#05070b] px-3 py-2 text-[11px] text-slate-200 placeholder:text-slate-600 focus:border-emerald-500/40 focus:outline-none"
                  />
                </div>
              </motion.div>
            ))}
          </div>
        )}
      </div>
    </SlideOverPanel>
  );
}
