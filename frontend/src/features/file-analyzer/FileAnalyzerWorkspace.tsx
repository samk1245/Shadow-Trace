import {
  AlertTriangle,
  Bookmark,
  BookmarkCheck,
  Bot,
  Check,
  Copy,
  FileCheck2,
  FileSearch,
  Lock,
  Search,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState, type DragEvent } from "react";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";
import { SkeletonTable } from "../../components/ui/MotionPrimitives";
import { StatusBanner } from "../../components/ui/StatusBanner";
import { ApiClientError, fileAnalyzerApi } from "../../lib/api";
import { cn } from "../../lib/cn";
import { useEvidenceVault } from "../../lib/investigationStore";
import type { FileAnalysisListItem, FileAnalysisResponse } from "../../types/analyses";
import type { RoleName } from "../../types/auth";
import type { ThreatClassification } from "../../types/urlAnalysis";

interface FileAnalyzerWorkspaceProps {
  activeRole: RoleName;
  workspaceId?: string;
  onAskAi?: (analysisId: string) => void;
  onLookupHash?: (sha256: string) => void;
}

const CLASSIFICATION_TONE: Record<ThreatClassification, "emerald" | "amber" | "red"> = {
  benign: "emerald",
  suspicious: "amber",
  malicious: "red",
};

const SEVERITY_TONE: Record<"low" | "medium" | "high" | "critical", "neutral" | "amber" | "red"> = {
  low: "neutral",
  medium: "amber",
  high: "red",
  critical: "red",
};

function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function FileAnalyzerWorkspace({
  activeRole,
  workspaceId = "",
  onAskAi,
  onLookupHash,
}: FileAnalyzerWorkspaceProps) {
  const { bookmarkEvidence, isBookmarked } = useEvidenceVault(workspaceId);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [dragging, setDragging] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedHash, setCopiedHash] = useState<string | null>(null);

  const [analysis, setAnalysis] = useState<FileAnalysisResponse | null>(null);
  const [history, setHistory] = useState<FileAnalysisListItem[]>([]);
  const [historyFilter, setHistoryFilter] = useState<ThreatClassification | "">("");
  const [historyPage, setHistoryPage] = useState(1);
  const [totalPages, setTotalPages] = useState(0);
  const [loadingHistory, setLoadingHistory] = useState(true);

  const canAnalyze = activeRole !== "viewer";

  const loadHistory = useCallback(async () => {
    setLoadingHistory(true);
    try {
      const data = await fileAnalyzerApi.getHistory({
        page: historyPage,
        pageSize: 8,
        classification: historyFilter,
      });
      setHistory(data.items);
      setTotalPages(data.pagination.total_pages);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load file scan history.");
    } finally {
      setLoadingHistory(false);
    }
  }, [historyFilter, historyPage]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  async function runFileAnalysis(targetFile: File) {
    if (!canAnalyze) {
      return;
    }
    setError(null);
    setSubmitting(true);
    setSelectedFile(targetFile);
    try {
      const result = await fileAnalyzerApi.analyze(targetFile);
      setAnalysis(result);
      setHistoryPage(1);
      await loadHistory();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Static file inspection failed.");
    } finally {
      setSubmitting(false);
    }
  }

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setDragging(false);
    if (!canAnalyze || submitting) {
      return;
    }
    const dropped = event.dataTransfer.files?.[0];
    if (dropped) {
      void runFileAnalysis(dropped);
    }
  }

  async function handleSelectHistory(id: string) {
    setError(null);
    try {
      const detail = await fileAnalyzerApi.getDetail(id);
      setAnalysis(detail);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load file scan record.");
    }
  }

  async function handleCopy(label: string, val: string) {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedHash(label);
      window.setTimeout(() => setCopiedHash(null), 1600);
    } catch {
      // Clipboard may be unavailable in headless tests
    }
  }

  return (
    <div className="space-y-6">
      <Card elevated>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="emerald">Phase 4 Active</Badge>
              <Badge tone="blue">Zero-Execution Static Quarantine</Badge>
            </div>
            <h2 className="mt-2 font-[var(--font-display)] text-2xl font-semibold tracking-tight text-slate-50">
              Suspicious File Static Analyzer
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Inspects magic bytes, extension spoofing, Shannon entropy, Office macros, ZIP archives,
              script payloads, and SHA-256 reputation strictly in memory without executing files.
            </p>
          </div>
        </div>

        <div
          onDragOver={(e) => {
            e.preventDefault();
            if (canAnalyze && !submitting) {
              setDragging(true);
            }
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
          className={cn(
            "mt-5 flex flex-col items-center justify-center rounded-2xl border-2 border-dashed px-6 py-8 text-center transition",
            dragging
              ? "border-emerald-400 bg-emerald-500/5"
              : "border-slate-800 bg-[#06070a]/90 hover:border-slate-700",
            (!canAnalyze || submitting) && "opacity-60",
          )}
        >
          <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-slate-800 bg-[#0d1017] text-emerald-400">
            <Upload className="h-5 w-5" />
          </div>
          <p className="mt-3 text-sm font-medium text-slate-100">
            {submitting
              ? `Inspecting ${selectedFile?.name ?? "file"} statically...`
              : "Drag and drop a suspicious file here, or choose from disk"}
          </p>
          <p className="mt-1 text-xs text-slate-400">
            Bounded memory stream (max 10 MB) · Magic-byte verification · Never executed
          </p>

          <input
            ref={fileInputRef}
            id="file-analyzer-input"
            type="file"
            aria-label="Upload file for static analysis"
            disabled={!canAnalyze || submitting}
            onChange={(e) => {
              const chosen = e.target.files?.[0];
              if (chosen) {
                void runFileAnalysis(chosen);
              }
              e.target.value = "";
            }}
            className="hidden"
          />

          <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
            <button
              type="button"
              disabled={!canAnalyze || submitting}
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <FileSearch className="h-4 w-4" />
              <span>{submitting ? "Inspecting..." : "Select File to Inspect"}</span>
            </button>

            {canAnalyze ? (
              <>
                <button
                  type="button"
                  disabled={submitting}
                  onClick={() =>
                    void runFileAnalysis(
                      new File(
                        ["ShadowTrace benign security checklist artifact.\nNo macros or scripts."],
                        "security_notes.txt",
                        { type: "text/plain" },
                      ),
                    )
                  }
                  className="rounded-xl border border-slate-800 bg-[#0d1017] px-3 py-2 font-mono text-[11px] text-slate-300 transition hover:border-sky-500/40 hover:text-sky-300"
                >
                  Test Benign TXT
                </button>
                <button
                  type="button"
                  disabled={submitting}
                  onClick={() =>
                    void runFileAnalysis(
                      new File(
                        ["MZ\x90\x00powershell -EncodedCommand SGVsbG8AVwBvAHIAbABkAA=="],
                        "invoice.pdf.exe",
                        { type: "application/pdf" },
                      ),
                    )
                  }
                  className="rounded-xl border border-slate-800 bg-[#0d1017] px-3 py-2 font-mono text-[11px] text-amber-300 transition hover:border-amber-500/40"
                >
                  Test Spoofed MZ
                </button>
              </>
            ) : (
              <span className="text-xs text-amber-300">
                Viewer role is read-only. Analyst role or higher required to upload files.
              </span>
            )}
          </div>
        </div>
      </Card>

      {error ? (
        <StatusBanner variant="error" title="Static File Inspection Notice" description={error} />
      ) : null}

      {analysis ? (
        <div className="space-y-6">
          <Card elevated tilt>
            <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
              <div className="min-w-0 space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={CLASSIFICATION_TONE[analysis.classification]}>
                    {analysis.classification.toUpperCase()} · {analysis.risk_score}/100
                  </Badge>
                  <Badge tone="blue">{analysis.magic_type}</Badge>
                  {analysis.metadata_summary.extension_magic_mismatch ? (
                    <Badge tone="red">Magic Mismatch</Badge>
                  ) : null}
                  {analysis.metadata_summary.double_extension_detected ? (
                    <Badge tone="red">Double Extension</Badge>
                  ) : null}
                  {analysis.metadata_summary.executable_format ? (
                    <Badge tone="amber">Executable Format</Badge>
                  ) : null}
                  {onAskAi ? (
                    <button
                      type="button"
                      onClick={() => onAskAi(analysis.id)}
                      className="inline-flex items-center gap-1 rounded-lg border border-sky-500/40 bg-sky-500/10 px-2.5 py-0.5 text-[11px] font-medium text-sky-300 hover:bg-sky-500/20"
                    >
                      <Bot className="h-3 w-3" />
                      <span>Ask AI</span>
                    </button>
                  ) : null}
                  {onLookupHash ? (
                    <button
                      type="button"
                      onClick={() => onLookupHash(analysis.sha256_hash)}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-[#06070a] px-2.5 py-0.5 text-[11px] font-medium text-slate-200 hover:border-emerald-500/40"
                    >
                      <Search className="h-3 w-3" />
                      <span>Lookup SHA-256</span>
                    </button>
                  ) : null}
                  <button
                    type="button"
                    onClick={() =>
                      bookmarkEvidence({
                        entityType: "file",
                        entityId: analysis.id,
                        title: analysis.sanitized_filename,
                        subtitle: `${analysis.magic_type} · SHA-256 ${analysis.sha256_hash.slice(0, 14)}...`,
                        severityOrVerdict: analysis.classification,
                      })
                    }
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-[#06070a] px-2.5 py-0.5 text-[11px] font-medium text-cyan-300 hover:border-cyan-400/40"
                  >
                    {isBookmarked("file", analysis.id) ? (
                      <BookmarkCheck className="h-3 w-3" />
                    ) : (
                      <Bookmark className="h-3 w-3" />
                    )}
                    <span>{isBookmarked("file", analysis.id) ? "Bookmarked" : "Bookmark"}</span>
                  </button>
                </div>

                <p className="truncate font-mono text-sm text-slate-100">
                  {analysis.sanitized_filename}{" "}
                  <span className="text-slate-500">({formatBytes(analysis.file_size_bytes)})</span>
                </p>
                <p className="text-xs text-slate-400">
                  Declared ext:{" "}
                  <span className="font-mono text-slate-200">{analysis.declared_extension}</span> ·
                  Detected MIME:{" "}
                  <span className="font-mono text-slate-200">{analysis.detected_mime}</span> ·
                  Entropy:{" "}
                  <span className="font-mono text-slate-200">
                    {analysis.metadata_summary.shannon_entropy} bits/byte
                  </span>
                </p>
              </div>

              <div className="flex shrink-0 items-center gap-3 rounded-2xl border border-slate-800 bg-[#06070a] px-4 py-3">
                <div
                  className={cn(
                    "font-[var(--font-display)] text-3xl font-bold tabular-nums",
                    analysis.risk_score >= 65
                      ? "text-rose-400"
                      : analysis.risk_score >= 30
                        ? "text-amber-300"
                        : "text-emerald-400",
                  )}
                >
                  {analysis.risk_score}
                </div>
                <div className="text-[11px] text-slate-400">
                  <div className="font-semibold text-slate-200">Risk Score</div>
                  <div>0–100 Scale</div>
                </div>
              </div>
            </div>

            <div className="mt-4 grid gap-4 border-t border-slate-800/80 pt-4 md:grid-cols-2">
              <div className="rounded-xl border border-slate-800/80 bg-[#06070a] p-3.5">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Assessment Explanation
                </p>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-200">
                  {analysis.explanation}
                </p>
              </div>
              <div className="rounded-xl border border-slate-800/80 bg-[#06070a] p-3.5">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-emerald-400">
                  Recommended Action
                </p>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-200">
                  {analysis.recommended_action}
                </p>
              </div>
            </div>
          </Card>

          <div className="grid gap-6 lg:grid-cols-2">
            <Card>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <FileCheck2 className="h-4 w-4 text-sky-400" />
                  <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                    Hashes & Static Structure
                  </h3>
                </div>
                <Badge tone="neutral">Static Only</Badge>
              </div>

              <div className="mt-4 space-y-2.5 text-xs">
                <div className="rounded-xl border border-slate-800/80 bg-[#06070a] p-3">
                  <div className="flex items-center justify-between text-[10px] uppercase tracking-wider text-slate-500">
                    <span>SHA-256 Digest</span>
                    <button
                      type="button"
                      onClick={() => void handleCopy("sha256", analysis.sha256_hash)}
                      className="inline-flex items-center gap-1 text-sky-300 hover:text-sky-200"
                    >
                      {copiedHash === "sha256" ? (
                        <Check className="h-3 w-3" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                      <span>{copiedHash === "sha256" ? "Copied" : "Copy"}</span>
                    </button>
                  </div>
                  <p className="mt-1 break-all font-mono text-[11px] text-slate-200">
                    {analysis.sha256_hash}
                  </p>
                </div>

                {analysis.md5_hash ? (
                  <div className="rounded-xl border border-slate-800/80 bg-[#06070a] p-3">
                    <div className="text-[10px] uppercase tracking-wider text-slate-500">
                      MD5 Fingerprint
                    </div>
                    <p className="mt-1 font-mono text-[11px] text-slate-300">
                      {analysis.md5_hash}
                    </p>
                  </div>
                ) : null}

                <div className="grid grid-cols-2 gap-2.5">
                  <div className="rounded-xl border border-slate-800/80 bg-[#06070a] p-2.5">
                    <div className="text-[10px] uppercase tracking-wider text-slate-500">
                      Script Patterns
                    </div>
                    <div className="mt-1 font-mono text-xs text-slate-200">
                      {analysis.metadata_summary.script_indicators.length > 0
                        ? analysis.metadata_summary.script_indicators.join(", ")
                        : "None"}
                    </div>
                  </div>
                  <div className="rounded-xl border border-slate-800/80 bg-[#06070a] p-2.5">
                    <div className="text-[10px] uppercase tracking-wider text-slate-500">
                      Macro Indicators
                    </div>
                    <div className="mt-1 font-mono text-xs text-slate-200">
                      {analysis.metadata_summary.macro_indicators.length > 0
                        ? analysis.metadata_summary.macro_indicators.join(", ")
                        : "None"}
                    </div>
                  </div>
                </div>

                {analysis.metadata_summary.archive_entry_count !== null ? (
                  <div className="rounded-xl border border-slate-800/80 bg-[#06070a] p-3">
                    <div className="text-[10px] uppercase tracking-wider text-slate-500">
                      Archive Structure ({analysis.metadata_summary.archive_entry_count} entries)
                    </div>
                    <p className="mt-1 text-slate-300">
                      Encrypted: {analysis.metadata_summary.archive_encrypted ? "Yes" : "No"} ·
                      Suspicious entries:{" "}
                      {analysis.metadata_summary.archive_suspicious_entries.length > 0
                        ? analysis.metadata_summary.archive_suspicious_entries.join(", ")
                        : "None"}
                    </p>
                  </div>
                ) : null}
              </div>
            </Card>

            <Card>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Lock className="h-4 w-4 text-emerald-400" />
                  <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                    Hash Threat Intelligence & Indicators
                  </h3>
                </div>
                <Badge
                  tone={
                    analysis.intel_verification.verdict === "malicious"
                      ? "red"
                      : analysis.intel_verification.verdict === "clean"
                        ? "emerald"
                        : "neutral"
                  }
                >
                  {analysis.intel_verification.verdict}
                </Badge>
              </div>
              <p className="mt-2 text-xs text-slate-400">{analysis.intel_verification.summary}</p>

              <div className="mt-4">
                {analysis.indicators.length === 0 ? (
                  <div className="flex items-center gap-2.5 rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-3 text-xs text-emerald-200">
                    <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
                    <span>No static spoofing, macro, script, or malware hash indicators triggered.</span>
                  </div>
                ) : (
                  <ul className="space-y-2">
                    {analysis.indicators.map((ind) => (
                      <li
                        key={`${ind.code}-${ind.evidence}`}
                        className="rounded-xl border border-slate-800/80 bg-[#06070a] p-3"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-slate-100">{ind.label}</span>
                          <div className="flex items-center gap-1.5">
                            <Badge tone={SEVERITY_TONE[ind.severity]}>{ind.severity}</Badge>
                            <span className="font-mono text-[11px] text-slate-400">
                              +{ind.weight}
                            </span>
                          </div>
                        </div>
                        <p className="mt-1 text-[11px] text-slate-400">{ind.detail}</p>
                        <p className="mt-1 truncate font-mono text-[11px] text-sky-300">
                          Evidence: {ind.evidence}
                        </p>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </Card>
          </div>
        </div>
      ) : null}

      {/* History Table */}
      <Card>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
              Workspace File Inspection History
            </h3>
            <p className="text-xs text-slate-400">
              Non-executing metadata & hash verdicts stored per workspace.
            </p>
          </div>
          <select
            aria-label="Filter file history by classification"
            value={historyFilter}
            onChange={(e) => {
              setHistoryFilter(e.target.value as ThreatClassification | "");
              setHistoryPage(1);
            }}
            className="rounded-xl border border-slate-800 bg-[#06070a] px-3 py-1.5 text-xs text-slate-200 focus:outline-none"
          >
            <option value="">All Classifications</option>
            <option value="malicious">Malicious</option>
            <option value="suspicious">Suspicious</option>
            <option value="benign">Benign</option>
          </select>
        </div>

        <div className="st-table-scroll mt-4">
          {loadingHistory ? (
            <SkeletonTable rows={4} />
          ) : history.length === 0 ? (
            <div className="flex items-center gap-2 rounded-xl border border-slate-800/80 bg-[#06070a] p-4 text-xs text-slate-400">
              <AlertTriangle className="h-4 w-4 text-slate-500" />
              <span>No static file inspections recorded in this workspace yet.</span>
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="st-sticky-thead border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="py-2 pr-3">Filename</th>
                  <th className="py-2 pr-3">Magic Type</th>
                  <th className="py-2 pr-3">Verdict</th>
                  <th className="py-2 pr-3">SHA-256</th>
                  <th className="py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {history.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-900/40">
                    <td className="py-2.5 pr-3 font-mono text-slate-200">
                      {item.sanitized_filename}
                    </td>
                    <td className="py-2.5 pr-3 text-slate-400">{item.magic_type}</td>
                    <td className="py-2.5 pr-3">
                      <Badge tone={CLASSIFICATION_TONE[item.classification]}>
                        {item.classification} ({item.risk_score})
                      </Badge>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400">
                      {item.sha256_hash.slice(0, 14)}...
                    </td>
                    <td className="py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => void handleSelectHistory(item.id)}
                        className="rounded-lg border border-slate-800 bg-[#06070a] px-2.5 py-1 text-[11px] font-medium text-sky-300 transition hover:border-sky-500/40"
                      >
                        Inspect
                      </button>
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
              disabled={historyPage <= 1}
              onClick={() => setHistoryPage((p) => p - 1)}
              className="rounded-lg border border-slate-800 px-3 py-1 text-slate-300 disabled:opacity-40"
            >
              Previous
            </button>
            <span className="font-mono text-slate-400">
              Page {historyPage} / {totalPages}
            </span>
            <button
              type="button"
              disabled={historyPage >= totalPages}
              onClick={() => setHistoryPage((p) => p + 1)}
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
