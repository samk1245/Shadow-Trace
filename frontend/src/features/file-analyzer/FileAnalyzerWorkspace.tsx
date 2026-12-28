import { motion, useReducedMotion } from "framer-motion";
import {
  AlertTriangle,
  Bookmark,
  BookmarkCheck,
  Bot,
  Check,
  Copy,
  Download,
  FileCheck2,
  FileSearch,
  Lock,
  Search,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState, type DragEvent } from "react";
import { TextReveal } from "../../components/ui/AnimatedText";
import { Badge } from "../../components/ui/Badge";
import { Card, ExpandableCard } from "../../components/ui/Card";
import { SkeletonTable } from "../../components/ui/MotionPrimitives";
import { StatusBanner } from "../../components/ui/StatusBanner";
import { ApiClientError, activityApi, fileAnalyzerApi } from "../../lib/api";
import { cn } from "../../lib/cn";
import { downloadCsvFile } from "../../lib/csv";
import { useEvidenceVault } from "../../lib/investigationStore";
import type { FileAnalysisListItem, FileAnalysisResponse } from "../../types/analyses";
import type { RoleName } from "../../types/auth";
import type { RecordFocusTarget } from "../../types/intelligence";
import type { ThreatClassification } from "../../types/urlAnalysis";

interface FileAnalyzerWorkspaceProps {
  activeRole: RoleName;
  workspaceId?: string;
  focusRecord?: RecordFocusTarget | null;
  onAskAi?: (analysisId: string) => void;
  onLookupHash?: (sha256: string) => void;
}

const CLASSIFICATION_TONE: Record<ThreatClassification, "emerald" | "orange" | "red"> = {
  benign: "emerald",
  suspicious: "orange",
  malicious: "red",
};

const SEVERITY_TONE: Record<"low" | "medium" | "high" | "critical", "neutral" | "orange" | "red"> = {
  low: "neutral",
  medium: "orange",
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
  focusRecord,
  onAskAi,
  onLookupHash,
}: FileAnalyzerWorkspaceProps) {
  const prefersReduced = useReducedMotion();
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
  const [historyQuery, setHistoryQuery] = useState("");
  const [historySortBy, setHistorySortBy] = useState<"created_at" | "risk_score" | "file_size_bytes">("created_at");
  const [historySortDir, setHistorySortDir] = useState<"asc" | "desc">("desc");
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
        q: historyQuery,
        sortBy: historySortBy,
        sortDir: historySortDir,
      });
      setHistory(data.items);
      setTotalPages(data.pagination.total_pages);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load file scan history.");
    } finally {
      setLoadingHistory(false);
    }
  }, [historyFilter, historyPage, historyQuery, historySortBy, historySortDir]);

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

  const handleSelectHistory = useCallback(async (id: string) => {
    setError(null);
    try {
      const detail = await fileAnalyzerApi.getDetail(id);
      setAnalysis(detail);
      void activityApi
        .recordRecentAccess({
          entity_type: "file",
          entity_id: detail.id,
          title: detail.sanitized_filename,
          subtitle: `${detail.magic_type} · Risk ${detail.risk_score}/100`,
          verdict_or_severity: detail.classification,
        })
        .catch(() => {});
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load file scan record.");
    }
  }, []);

  useEffect(() => {
    if (focusRecord?.id) {
      void handleSelectHistory(focusRecord.id);
    }
  }, [focusRecord, handleSelectHistory]);

  async function handleCopy(label: string, val: string) {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedHash(label);
      window.setTimeout(() => setCopiedHash(null), 1600);
    } catch {
      // Clipboard unavailable in headless tests
    }
  }

  return (
    <div className="space-y-8">
      {/* Open Quarantine Masthead + Split Dropzone */}
      <section className="space-y-6 border-b border-slate-800/80 pb-7">
        <div className="space-y-2">
          <div className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.18em] text-orange-300">
            <span className="h-1.5 w-1.5 rounded-full bg-orange-400" />
            <span>Zero-Execution Static Quarantine</span>
          </div>
          <TextReveal
            as="h2"
            text="Suspicious File Static Analyzer"
            accent="ember"
            variant="slide-right"
            className="font-[var(--font-display)] text-2xl font-bold tracking-tight sm:text-3xl"
          />
          <p className="max-w-2xl text-xs leading-relaxed text-slate-400">
            Inspects magic bytes, extension spoofing, Shannon entropy, Office macros, ZIP archives,
            and SHA-256 reputation strictly in memory without executing files.
          </p>
        </div>

        <div className="grid gap-6 lg:grid-cols-12">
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
              "relative flex flex-col items-center justify-center overflow-hidden rounded-xl border border-dashed px-6 py-8 text-center transition lg:col-span-8",
              dragging
                ? "border-emerald-400 bg-emerald-500/6"
                : "border-slate-700/80 bg-[#070b12] hover:border-slate-600",
              (!canAnalyze || submitting) && "opacity-65",
            )}
          >
            {(dragging || submitting) && !prefersReduced ? (
              <div
                aria-hidden="true"
                className="st-scan-line pointer-events-none absolute inset-x-0 top-0 h-10 bg-gradient-to-b from-emerald-400/20 to-transparent"
              />
            ) : null}

            <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-slate-800 bg-[#0b1018] text-orange-300">
              <Upload className="h-5 w-5" />
            </div>
            <p className="mt-3 font-[var(--font-display)] text-sm font-semibold text-slate-100">
              {submitting
                ? `Inspecting ${selectedFile?.name ?? "file"} statically...`
                : "Drag and drop a suspicious file here, or choose from disk"}
            </p>
            <p className="mt-1 font-mono text-[11px] text-slate-400">
              Bounded 10 MB memory stream · Magic-byte check · Never executed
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

            <div className="mt-5 flex flex-wrap items-center justify-center gap-2">
              <button
                type="button"
                disabled={!canAnalyze || submitting}
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-bold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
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
                    className="rounded-lg border border-slate-800 bg-[#0b1018] px-3 py-2 font-mono text-[11px] text-slate-300 transition hover:border-cyan-400/40 hover:text-cyan-300"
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
                    className="rounded-lg border border-orange-500/30 bg-orange-500/8 px-3 py-2 font-mono text-[11px] text-orange-300 transition hover:border-orange-400/60"
                  >
                    Test Spoofed MZ
                  </button>
                </>
              ) : (
                <span className="text-xs text-orange-300">
                  Viewer role is read-only. Analyst role or higher required to upload files.
                </span>
              )}
            </div>
          </div>

          <div className="flex flex-col justify-between border-l-2 border-orange-400/50 pl-5 lg:col-span-4">
            <div className="space-y-3">
              <p className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
                Quarantine Guarantees
              </p>
              <ul className="space-y-2.5 text-xs text-slate-300">
                <li className="flex items-start gap-2">
                  <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-400" />
                  <span>Zero disk execution or child-process spawning.</span>
                </li>
                <li className="flex items-start gap-2">
                  <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400" />
                  <span>Detects double extensions and Unicode Bidi RTLO spoofing.</span>
                </li>
                <li className="flex items-start gap-2">
                  <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-orange-400" />
                  <span>Inspects PE/ELF headers, Office VBA macros, and archive entries.</span>
                </li>
              </ul>
            </div>
            <p className="mt-4 font-mono text-[11px] text-slate-500">
              SHA-256 + MD5 digests computed purely in memory.
            </p>
          </div>
        </div>
      </section>

      {error ? (
        <StatusBanner variant="error" title="Static File Inspection Notice" description={error} />
      ) : null}

      {analysis ? (
        <motion.div
          key={analysis.id}
          initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.24, ease: [0.22, 1, 0.36, 1] }}
          className="space-y-6"
        >
            <Card
              elevated
              tilt
              accentTop={analysis.classification === "benign" ? "emerald" : "orange"}
              glow={analysis.classification === "benign" ? "emerald" : "orange"}
            >
              <div className="flex flex-col gap-5 md:flex-row md:items-center md:justify-between">
                <div className="min-w-0 space-y-2.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={CLASSIFICATION_TONE[analysis.classification]}>
                      {analysis.classification.toUpperCase()} · {analysis.risk_score}/100
                    </Badge>
                    <Badge tone="cyan">{analysis.magic_type}</Badge>
                    {analysis.metadata_summary.extension_magic_mismatch ? (
                      <Badge tone="red">Magic Mismatch</Badge>
                    ) : null}
                    {analysis.metadata_summary.double_extension_detected ? (
                      <Badge tone="red">Double Extension</Badge>
                    ) : null}
                    {analysis.metadata_summary.executable_format ? (
                      <Badge tone="orange">Executable Format</Badge>
                    ) : null}
                    {onAskAi ? (
                      <button
                        type="button"
                        onClick={() => onAskAi(analysis.id)}
                        className="inline-flex items-center gap-1 rounded-md border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-0.5 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/20"
                      >
                        <Bot className="h-3 w-3" />
                        <span>Ask AI</span>
                      </button>
                    ) : null}
                    {onLookupHash ? (
                      <button
                        type="button"
                        onClick={() => onLookupHash(analysis.sha256_hash)}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-[#06090f] px-2.5 py-0.5 text-[11px] font-medium text-slate-200 hover:border-emerald-500/40"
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
                      className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-[#06090f] px-2.5 py-0.5 text-[11px] font-medium text-cyan-300 hover:border-cyan-400/40"
                    >
                      {isBookmarked("file", analysis.id) ? (
                        <BookmarkCheck className="h-3 w-3" />
                      ) : (
                        <Bookmark className="h-3 w-3" />
                      )}
                      <span>{isBookmarked("file", analysis.id) ? "Bookmarked" : "Bookmark"}</span>
                    </button>
                  </div>

                  <p className="truncate font-mono text-sm font-semibold text-slate-100">
                    {analysis.sanitized_filename}{" "}
                    <span className="text-slate-500">({formatBytes(analysis.file_size_bytes)})</span>
                  </p>
                  <p className="text-xs text-slate-400">
                    Declared ext:{" "}
                    <span className="font-mono text-slate-200">{analysis.declared_extension}</span>{" "}
                    · Detected MIME:{" "}
                    <span className="font-mono text-slate-200">{analysis.detected_mime}</span> ·
                    Entropy:{" "}
                    <span className="font-mono text-orange-300">
                      {analysis.metadata_summary.shannon_entropy} bits/byte
                    </span>
                  </p>
                </div>

                <div className="flex shrink-0 items-center gap-4 border-l border-slate-800/80 pl-5">
                  <div>
                    <div
                      className={cn(
                        "font-[var(--font-display)] text-4xl font-extrabold tabular-nums",
                        analysis.risk_score >= 65
                          ? "text-rose-400"
                          : analysis.risk_score >= 30
                            ? "text-orange-300"
                            : "text-emerald-400",
                      )}
                    >
                      {analysis.risk_score}
                    </div>
                    <div className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                      Risk / 100
                    </div>
                  </div>
                </div>
              </div>

              <div className="mt-5 grid gap-5 border-t border-slate-800/80 pt-4 md:grid-cols-2">
                <div className="border-l-2 border-slate-700 pl-3.5">
                  <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    Assessment Explanation
                  </p>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-200">
                    {analysis.explanation}
                  </p>
                </div>
                <div className="border-l-2 border-emerald-500/60 pl-3.5">
                  <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-emerald-400">
                    Recommended Action
                  </p>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-200">
                    {analysis.recommended_action}
                  </p>
                </div>
              </div>
            </Card>

            <div className="grid gap-6 lg:grid-cols-12">
              <div className="st-panel space-y-4 rounded-xl p-5 lg:col-span-5">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <FileCheck2 className="h-4 w-4 text-cyan-400" />
                    <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                      Hashes & Static Structure
                    </h3>
                  </div>
                  <Badge tone="neutral">Static Only</Badge>
                </div>

                {/* Shannon Entropy Visual Meter */}
                <div className="space-y-1.5 border-b border-slate-800/75 pb-3.5">
                  <div className="flex items-center justify-between font-mono text-[11px]">
                    <span className="text-slate-400">Shannon Entropy</span>
                    <span className="text-orange-300">
                      {analysis.metadata_summary.shannon_entropy} / 8.00
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-emerald-400 via-orange-400 to-rose-400"
                      style={{
                        width: `${Math.min(100, (analysis.metadata_summary.shannon_entropy / 8) * 100)}%`,
                      }}
                    />
                  </div>
                </div>

                <div className="space-y-3 text-xs">
                  <div>
                    <div className="flex items-center justify-between font-mono text-[10px] uppercase tracking-wider text-slate-500">
                      <span>SHA-256 Digest</span>
                      <button
                        type="button"
                        onClick={() => void handleCopy("sha256", analysis.sha256_hash)}
                        className="inline-flex items-center gap-1 text-cyan-300 hover:text-cyan-200"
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
                    <div className="border-t border-slate-800/70 pt-2.5">
                      <div className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                        MD5 Fingerprint
                      </div>
                      <p className="mt-1 font-mono text-[11px] text-slate-300">
                        {analysis.md5_hash}
                      </p>
                    </div>
                  ) : null}

                  <div className="grid grid-cols-2 gap-4 border-t border-slate-800/70 pt-3">
                    <div>
                      <div className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                        Script Patterns
                      </div>
                      <div className="mt-1 font-mono text-xs text-slate-200">
                        {analysis.metadata_summary.script_indicators.length > 0
                          ? analysis.metadata_summary.script_indicators.join(", ")
                          : "None"}
                      </div>
                    </div>
                    <div>
                      <div className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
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
                    <div className="border-t border-slate-800/70 pt-3">
                      <div className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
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
              </div>

              <div className="space-y-4 lg:col-span-7">
                <div className="st-panel rounded-xl p-5">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <Lock className="h-4 w-4 text-emerald-400" />
                      <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                        Hash Threat Intelligence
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
                </div>

                <div className="space-y-2.5">
                  <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                    Triggered Static Indicators ({analysis.indicators.length})
                  </h3>
                  {analysis.indicators.length === 0 ? (
                    <div className="flex items-center gap-2.5 rounded-xl border border-emerald-500/25 bg-emerald-500/6 p-4 text-xs text-emerald-200">
                      <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
                      <span>
                        No static spoofing, macro, script, or malware hash indicators triggered.
                      </span>
                    </div>
                  ) : (
                    analysis.indicators.map((ind, idx) => (
                      <ExpandableCard
                        key={`${ind.code}-${ind.evidence}`}
                        defaultOpen={idx === 0}
                        accent={ind.severity === "critical" || ind.severity === "high" ? "orange" : "cyan"}
                        title={ind.label}
                        badge={<Badge tone={SEVERITY_TONE[ind.severity]}>{ind.severity}</Badge>}
                        meta={
                          <span className="font-mono text-[11px] font-semibold text-orange-300">
                            +{ind.weight} pts
                          </span>
                        }
                      >
                        <div className="space-y-2 text-xs">
                          <p className="leading-relaxed text-slate-300">{ind.detail}</p>
                          <p className="truncate font-mono text-[11px] text-cyan-300">
                            Evidence: {ind.evidence}
                          </p>
                        </div>
                      </ExpandableCard>
                    ))
                  )}
                </div>
              </div>
            </div>
          </motion.div>
        ) : null}

      {/* History Table */}
      <div className="st-panel rounded-xl p-5">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
              Workspace File Inspection History
            </h3>
            <p className="text-xs text-slate-400">
              Non-executing metadata & hash verdicts stored per workspace.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <div className="relative">
              <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-500" />
              <input
                type="text"
                aria-label="Search file scan history"
                value={historyQuery}
                onChange={(e) => {
                  setHistoryQuery(e.target.value);
                  setHistoryPage(1);
                }}
                placeholder="Search filename or SHA-256..."
                className="w-44 rounded-lg border border-slate-800 bg-[#06090f] py-1.5 pr-2.5 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/50 focus:outline-none"
              />
            </div>
            <select
              aria-label="Filter file history by classification"
              value={historyFilter}
              onChange={(e) => {
                setHistoryFilter(e.target.value as ThreatClassification | "");
                setHistoryPage(1);
              }}
              className="rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none"
            >
              <option value="">All Verdicts</option>
              <option value="malicious">Malicious</option>
              <option value="suspicious">Suspicious</option>
              <option value="benign">Benign</option>
            </select>
            <select
              aria-label="Sort file history by"
              value={historySortBy}
              onChange={(e) => {
                setHistorySortBy(
                  e.target.value as "created_at" | "risk_score" | "file_size_bytes",
                );
                setHistoryPage(1);
              }}
              className="rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none"
            >
              <option value="created_at">Sort: Date</option>
              <option value="risk_score">Sort: Risk Score</option>
              <option value="file_size_bytes">Sort: File Size</option>
            </select>
            <button
              type="button"
              onClick={() => {
                setHistorySortDir((prev) => (prev === "desc" ? "asc" : "desc"));
                setHistoryPage(1);
              }}
              className="rounded-lg border border-slate-800 bg-[#06090f] px-2 py-1.5 font-mono text-slate-200 hover:border-cyan-400/40"
            >
              {historySortDir === "desc" ? "DESC" : "ASC"}
            </button>
            <button
              type="button"
              disabled={history.length === 0}
              onClick={() =>
                downloadCsvFile(
                  "shadowtrace-file-history.csv",
                  ["Filename", "Magic Type", "Classification", "Risk Score", "SHA-256", "Created At"],
                  history.map((h) => [
                    h.sanitized_filename,
                    h.magic_type,
                    h.classification,
                    h.risk_score,
                    h.sha256_hash,
                    h.created_at,
                  ]),
                )
              }
              className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 text-slate-200 hover:border-emerald-400/40 disabled:opacity-40"
            >
              <Download className="h-3.5 w-3.5 text-emerald-400" />
              <span>CSV</span>
            </button>
          </div>
        </div>

        <div className="st-table-scroll mt-4">
          {loadingHistory ? (
            <SkeletonTable rows={4} />
          ) : history.length === 0 ? (
            <div className="flex items-center gap-2 rounded-lg border border-slate-800/80 bg-[#06090f] p-4 text-xs text-slate-400">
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
                  <tr key={item.id} className="transition-colors hover:bg-slate-900/40">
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
                        className="rounded-md border border-slate-800 bg-[#06090f] px-2.5 py-1 text-[11px] font-medium text-cyan-300 transition hover:border-cyan-400/40"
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
              className="rounded-md border border-slate-800 px-3 py-1 text-slate-300 disabled:opacity-40"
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
              className="rounded-md border border-slate-800 px-3 py-1 text-slate-300 disabled:opacity-40"
            >
              Next
            </button>
          </div>
        ) : null}
      </div>
    </div>
  );
}
