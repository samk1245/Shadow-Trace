import {
  AlertTriangle,
  ArrowRight,
  Bookmark,
  BookmarkCheck,
  Bot,
  Clock,
  ExternalLink,
  Globe,
  Layers,
  Lock,
  Radar,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";
import { SkeletonTable } from "../../components/ui/MotionPrimitives";
import { StatusBanner } from "../../components/ui/StatusBanner";
import { ApiClientError, urlAnalyzerApi } from "../../lib/api";
import { cn } from "../../lib/cn";
import { useEvidenceVault } from "../../lib/investigationStore";
import type { RoleName } from "../../types/auth";
import type {
  ThreatClassification,
  UrlAnalysisListItem,
  UrlAnalysisResponse,
  UrlBatchAnalyzeResponse,
} from "../../types/urlAnalysis";

interface UrlAnalyzerWorkspaceProps {
  activeRole: RoleName;
  workspaceId?: string;
  prefillUrl?: { url: string; nonce: number } | null;
  onAskAi?: (analysisId: string) => void;
  onLookupDomain?: (domain: string) => void;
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

export function UrlAnalyzerWorkspace({
  activeRole,
  workspaceId = "",
  prefillUrl,
  onAskAi,
  onLookupDomain,
}: UrlAnalyzerWorkspaceProps) {
  const { bookmarkEvidence, isBookmarked } = useEvidenceVault(workspaceId);
  const [scanMode, setScanMode] = useState<"single" | "batch">("single");
  const [urlInput, setUrlInput] = useState("");
  const [batchInput, setBatchInput] = useState("");
  const [inspectNetwork, setInspectNetwork] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [selectedAnalysis, setSelectedAnalysis] = useState<UrlAnalysisResponse | null>(null);
  const [batchResult, setBatchResult] = useState<UrlBatchAnalyzeResponse | null>(null);
  const [history, setHistory] = useState<UrlAnalysisListItem[]>([]);
  const [historyFilter, setHistoryFilter] = useState<ThreatClassification | "">("");
  const [historyPage, setHistoryPage] = useState(1);
  const [totalPages, setTotalPages] = useState(0);
  const [loadingHistory, setLoadingHistory] = useState(true);

  const canAnalyze = activeRole !== "viewer";

  useEffect(() => {
    if (prefillUrl?.url) {
      setScanMode("single");
      setUrlInput(prefillUrl.url);
    }
  }, [prefillUrl]);

  const loadHistory = useCallback(async () => {
    setLoadingHistory(true);
    try {
      const data = await urlAnalyzerApi.getHistory({
        page: historyPage,
        pageSize: 8,
        classification: historyFilter,
      });
      setHistory(data.items);
      setTotalPages(data.pagination.total_pages);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load URL scan history.");
    } finally {
      setLoadingHistory(false);
    }
  }, [historyFilter, historyPage]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  async function handleAnalyze(event: FormEvent) {
    event.preventDefault();
    if (!canAnalyze) {
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      const result = await urlAnalyzerApi.analyze({
        url: urlInput.trim(),
        inspect_network: inspectNetwork,
      });
      setSelectedAnalysis(result);
      setHistoryPage(1);
      await loadHistory();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "URL analysis request failed.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleBatchAnalyze(event: FormEvent) {
    event.preventDefault();
    if (!canAnalyze) {
      return;
    }
    const urls = batchInput
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)
      .slice(0, 20);
    if (urls.length === 0) {
      setError("Paste at least one URL (one per line) to run batch inspection.");
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      const res = await urlAnalyzerApi.analyzeBatch({
        urls,
        inspect_network: inspectNetwork,
      });
      setBatchResult(res);
      if (res.results.length > 0) {
        setSelectedAnalysis(res.results[0]);
      }
      setHistoryPage(1);
      await loadHistory();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Batch URL analysis failed.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleOpenHistoryItem(id: string) {
    setError(null);
    try {
      const detail = await urlAnalyzerApi.getDetail(id);
      setSelectedAnalysis(detail);
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : "Failed to retrieve analysis details.",
      );
    }
  }

  return (
    <div className="space-y-6">
      <Card elevated>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="emerald">Phase 3 Active</Badge>
              <Badge tone="blue">SSRF-Protected Inspector</Badge>
            </div>
            <h2 className="mt-2 font-[var(--font-display)] text-2xl font-semibold tracking-tight text-slate-50">
              Intelligent URL Threat Analyzer
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Evaluates lexical phishing signals, SSRF-guarded HTTP redirect chains, RDAP domain
              registration age, and external threat intelligence feeds independently.
            </p>
          </div>

          <div className="inline-flex rounded-xl border border-slate-800 bg-[#06070a] p-1 text-xs">
            <button
              type="button"
              onClick={() => setScanMode("single")}
              className={cn(
                "rounded-lg px-3 py-1.5 font-medium transition",
                scanMode === "single"
                  ? "bg-emerald-500 text-slate-950"
                  : "text-slate-400 hover:text-slate-200",
              )}
            >
              Single URL
            </button>
            <button
              type="button"
              onClick={() => setScanMode("batch")}
              className={cn(
                "inline-flex items-center gap-1 rounded-lg px-3 py-1.5 font-medium transition",
                scanMode === "batch"
                  ? "bg-emerald-500 text-slate-950"
                  : "text-slate-400 hover:text-slate-200",
              )}
            >
              <Layers className="h-3.5 w-3.5" />
              <span>Batch Scan (Max 20)</span>
            </button>
          </div>
        </div>

        {scanMode === "single" ? (
          <form onSubmit={(e) => void handleAnalyze(e)} className="mt-5 space-y-3">
            <div className="flex flex-col gap-3 sm:flex-row">
              <div className="relative flex-1">
                <Globe className="pointer-events-none absolute top-3 left-3.5 h-4 w-4 text-slate-500" />
                <input
                  id="url-analyzer-input"
                  type="text"
                  required
                  disabled={!canAnalyze || submitting}
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://suspicious-domain.example/login"
                  aria-label="URL to analyze"
                  className="w-full rounded-xl border border-slate-800 bg-[#06070a] py-2.5 pr-4 pl-10 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20 disabled:opacity-50"
                />
              </div>

              <button
                type="submit"
                disabled={!canAnalyze || submitting || !urlInput.trim()}
                className="inline-flex shrink-0 items-center justify-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
              >
                <Search className="h-4 w-4" />
                <span>{submitting ? "Inspecting..." : "Analyze URL"}</span>
              </button>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
              <label className="inline-flex cursor-pointer items-center gap-2 text-slate-300">
                <input
                  type="checkbox"
                  checked={inspectNetwork}
                  disabled={!canAnalyze || submitting}
                  onChange={(e) => setInspectNetwork(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-700 bg-[#06070a] text-emerald-500"
                />
                <span>Run SSRF-guarded redirect probe, RDAP age, & external intel check</span>
              </label>

              {canAnalyze ? (
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-slate-500">Test samples:</span>
                  {[
                    { label: "Benign RFC", value: "https://example.com/security" },
                    {
                      label: "Phish Pattern",
                      value: "http://paypal.com.verify-account.tk/login/confirm",
                    },
                    { label: "SSRF Guard", value: "http://169.254.169.254/latest/meta-data/" },
                  ].map((sample) => (
                    <button
                      key={sample.label}
                      type="button"
                      onClick={() => setUrlInput(sample.value)}
                      className="rounded-lg border border-slate-800 bg-[#06070a] px-2.5 py-1 font-mono text-[11px] text-slate-300 transition hover:border-sky-500/40 hover:text-sky-300"
                    >
                      {sample.label}
                    </button>
                  ))}
                </div>
              ) : (
                <span className="text-amber-300">
                  Viewer role is read-only. Analyst role or higher required to run new scans.
                </span>
              )}
            </div>
          </form>
        ) : (
          <form onSubmit={(e) => void handleBatchAnalyze(e)} className="mt-5 space-y-3">
            <textarea
              rows={5}
              required
              disabled={!canAnalyze || submitting}
              value={batchInput}
              onChange={(e) => setBatchInput(e.target.value)}
              aria-label="Batch URLs to analyze"
              placeholder="Paste up to 20 URLs (one per line) for parallel static, ML & SSRF inspection..."
              className="w-full rounded-xl border border-slate-800 bg-[#06070a] p-3.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none"
            />
            <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex flex-wrap items-center gap-3">
                <label className="inline-flex cursor-pointer items-center gap-2 text-slate-300">
                  <input
                    type="checkbox"
                    checked={inspectNetwork}
                    disabled={!canAnalyze || submitting}
                    onChange={(e) => setInspectNetwork(e.target.checked)}
                    className="h-4 w-4 rounded border-slate-700 bg-[#06070a] text-emerald-500"
                  />
                  <span>Probe redirects & external intel</span>
                </label>
                {canAnalyze ? (
                  <button
                    type="button"
                    onClick={() =>
                      setBatchInput(
                        "https://example.com/security\nhttp://paypal.com.verify-account.tk/login/confirm\nhttp://169.254.169.254/latest/meta-data/",
                      )
                    }
                    className="rounded-lg border border-slate-800 bg-[#06070a] px-2.5 py-1 font-mono text-[11px] text-sky-300 hover:border-sky-500/40"
                  >
                    Load Sample Batch
                  </button>
                ) : null}
              </div>

              <button
                type="submit"
                disabled={!canAnalyze || submitting || !batchInput.trim()}
                className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
              >
                <Layers className="h-4 w-4" />
                <span>{submitting ? "Running Batch..." : "Run Batch Scan"}</span>
              </button>
            </div>
          </form>
        )}
      </Card>

      {error ? (
        <StatusBanner variant="error" title="URL Inspection Notice" description={error} />
      ) : null}

      {batchResult ? (
        <Card>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                Batch Inspection Summary ({batchResult.analyzed_count}/{batchResult.total_submitted} analyzed)
              </h3>
              <p className="text-xs text-slate-400">
                Click any URL below to inspect its full lexical, ML, redirect, and intel breakdown.
              </p>
            </div>
            <div className="flex flex-wrap gap-1.5">
              <Badge tone="emerald">Benign: {batchResult.benign_count}</Badge>
              <Badge tone="amber">Suspicious: {batchResult.suspicious_count}</Badge>
              <Badge tone="red">Malicious: {batchResult.malicious_count}</Badge>
            </div>
          </div>

          <div className="mt-3 grid gap-2 sm:grid-cols-2">
            {batchResult.results.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setSelectedAnalysis(item)}
                className="flex items-center justify-between gap-2 rounded-xl border border-slate-800 bg-[#06070a] p-2.5 text-left text-xs transition hover:border-emerald-500/40"
              >
                <span className="truncate font-mono text-slate-200">{item.normalized_url}</span>
                <Badge tone={CLASSIFICATION_TONE[item.classification]}>
                  {item.classification} · {item.risk_score}
                </Badge>
              </button>
            ))}
          </div>
          {batchResult.errors.length > 0 ? (
            <div className="mt-3 space-y-1 text-xs text-rose-300">
              {batchResult.errors.map((errItem) => (
                <p key={errItem.submitted_url}>
                  Skipped {errItem.submitted_url}: {errItem.error}
                </p>
              ))}
            </div>
          ) : null}
        </Card>
      ) : null}

      {selectedAnalysis ? (
        <div className="space-y-6">
          {/* Risk Verdict Summary */}
          <Card elevated tilt glow={selectedAnalysis.classification === "benign" ? "emerald" : "cyan"}>
            <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
              <div className="min-w-0 space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={CLASSIFICATION_TONE[selectedAnalysis.classification]}>
                    {selectedAnalysis.classification.toUpperCase()} · {selectedAnalysis.risk_score}/100
                  </Badge>
                  <Badge tone={selectedAnalysis.has_https ? "emerald" : "amber"}>
                    {selectedAnalysis.has_https ? "HTTPS" : "No HTTPS"}
                  </Badge>
                  {selectedAnalysis.is_shortener ? (
                    <Badge tone="amber">Shortener</Badge>
                  ) : null}
                  {selectedAnalysis.network_status === "blocked_ssrf" ? (
                    <Badge tone="red">SSRF Blocked</Badge>
                  ) : null}
                  {onAskAi ? (
                    <button
                      type="button"
                      onClick={() => onAskAi(selectedAnalysis.id)}
                      className="inline-flex items-center gap-1 rounded-lg border border-sky-500/40 bg-sky-500/10 px-2.5 py-0.5 text-[11px] font-medium text-sky-300 hover:bg-sky-500/20"
                    >
                      <Bot className="h-3 w-3" />
                      <span>Ask AI</span>
                    </button>
                  ) : null}
                  {onLookupDomain ? (
                    <button
                      type="button"
                      onClick={() => onLookupDomain(selectedAnalysis.registered_domain)}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-[#06070a] px-2.5 py-0.5 text-[11px] font-medium text-slate-200 hover:border-emerald-500/40"
                    >
                      <Search className="h-3 w-3" />
                      <span>Lookup Domain</span>
                    </button>
                  ) : null}
                  <button
                    type="button"
                    onClick={() =>
                      bookmarkEvidence({
                        entityType: "url",
                        entityId: selectedAnalysis.id,
                        title: selectedAnalysis.normalized_url,
                        subtitle: `Domain ${selectedAnalysis.registered_domain} · Risk ${selectedAnalysis.risk_score}/100`,
                        severityOrVerdict: selectedAnalysis.classification,
                      })
                    }
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-[#06070a] px-2.5 py-0.5 text-[11px] font-medium text-cyan-300 hover:border-cyan-400/40"
                  >
                    {isBookmarked("url", selectedAnalysis.id) ? (
                      <BookmarkCheck className="h-3 w-3" />
                    ) : (
                      <Bookmark className="h-3 w-3" />
                    )}
                    <span>
                      {isBookmarked("url", selectedAnalysis.id) ? "Bookmarked" : "Bookmark"}
                    </span>
                  </button>
                </div>

                <p className="truncate font-mono text-sm text-sky-300">
                  {selectedAnalysis.normalized_url}
                </p>
                <p className="text-xs text-slate-400">
                  Registered domain:{" "}
                  <span className="font-mono text-slate-200">
                    {selectedAnalysis.registered_domain}
                  </span>{" "}
                  · Domain age:{" "}
                  <span className="font-mono text-slate-200">
                    {selectedAnalysis.domain_age_days !== null
                      ? `${selectedAnalysis.domain_age_days} days`
                      : `Unavailable (${selectedAnalysis.rdap_status})`}
                  </span>
                  {selectedAnalysis.domain_registrar
                    ? ` · Registrar: ${selectedAnalysis.domain_registrar}`
                    : ""}
                </p>
              </div>

              <div className="flex shrink-0 items-center gap-3 rounded-2xl border border-slate-800 bg-[#06070a] px-4 py-3">
                <div
                  className={cn(
                    "font-[var(--font-display)] text-3xl font-bold tabular-nums",
                    selectedAnalysis.risk_score >= 65
                      ? "text-rose-400"
                      : selectedAnalysis.risk_score >= 30
                        ? "text-amber-300"
                        : "text-emerald-400",
                  )}
                >
                  {selectedAnalysis.risk_score}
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
                  {selectedAnalysis.explanation}
                </p>
              </div>
              <div className="rounded-xl border border-slate-800/80 bg-[#06070a] p-3.5">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-emerald-400">
                  Recommended Action
                </p>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-200">
                  {selectedAnalysis.recommended_action}
                </p>
              </div>
            </div>
          </Card>

          {/* Strict Separation: Local Heuristic/ML vs External Threat Intel */}
          <div className="grid gap-6 lg:grid-cols-2">
            <Card>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Radar className="h-4 w-4 text-sky-400" />
                  <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                    Lexical & ML Signal Layer
                  </h3>
                </div>
                <Badge tone="blue">
                  {selectedAnalysis.ml_prediction.status === "pending_phase_6"
                    ? "Heuristics Active · ML P6"
                    : "ML + Heuristics"}
                </Badge>
              </div>
              <p className="mt-2 text-xs text-slate-400">
                {selectedAnalysis.ml_prediction.summary}
              </p>

              <div className="mt-4 grid grid-cols-2 gap-2.5 text-xs sm:grid-cols-3">
                {[
                  { label: "URL Length", val: selectedAnalysis.lexical_features.url_length },
                  { label: "Subdomains", val: selectedAnalysis.lexical_features.subdomain_count },
                  { label: "Hyphens", val: selectedAnalysis.lexical_features.hyphen_count },
                  { label: "Domain Entropy", val: selectedAnalysis.lexical_features.domain_entropy },
                  {
                    label: "IP Literal",
                    val: selectedAnalysis.lexical_features.has_ip_literal ? "Yes" : "No",
                  },
                  {
                    label: "Punycode IDN",
                    val: selectedAnalysis.lexical_features.has_punycode ? "Yes" : "No",
                  },
                ].map((metric) => (
                  <div
                    key={metric.label}
                    className="rounded-xl border border-slate-800/80 bg-[#06070a] px-3 py-2"
                  >
                    <div className="text-[10px] uppercase tracking-wider text-slate-500">
                      {metric.label}
                    </div>
                    <div className="mt-0.5 font-mono text-sm text-slate-100">{metric.val}</div>
                  </div>
                ))}
              </div>
            </Card>

            <Card>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Lock className="h-4 w-4 text-emerald-400" />
                  <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                    External Threat Intelligence Verification
                  </h3>
                </div>
                <Badge
                  tone={
                    selectedAnalysis.intel_verification.verdict === "malicious"
                      ? "red"
                      : selectedAnalysis.intel_verification.verdict === "clean"
                        ? "emerald"
                        : "neutral"
                  }
                >
                  {selectedAnalysis.intel_verification.verdict}
                </Badge>
              </div>
              <p className="mt-2 text-xs leading-relaxed text-slate-400">
                {selectedAnalysis.intel_verification.summary}
              </p>

              <div className="mt-4 space-y-2">
                {selectedAnalysis.intel_verification.providers.length > 0 ? (
                  selectedAnalysis.intel_verification.providers.map((provider) => (
                    <div
                      key={provider.provider}
                      className="flex items-center justify-between rounded-xl border border-slate-800/80 bg-[#06070a] px-3 py-2 text-xs"
                    >
                      <div>
                        <span className="font-medium capitalize text-slate-200">
                          {provider.provider}
                        </span>
                        {provider.detail ? (
                          <p className="text-[11px] text-slate-400">{provider.detail}</p>
                        ) : null}
                      </div>
                      <Badge tone={provider.verdict === "malicious" ? "red" : "neutral"}>
                        {provider.status === "not_configured" ? "Not Configured" : provider.verdict}
                      </Badge>
                    </div>
                  ))
                ) : (
                  <p className="rounded-xl border border-slate-800/80 bg-[#06070a] px-3 py-2.5 text-xs text-slate-400">
                    No provider telemetry recorded for this scan mode.
                  </p>
                )}
              </div>
            </Card>
          </div>

          {/* Indicators + Redirect Chain */}
          <div className="grid gap-6 lg:grid-cols-2">
            <Card>
              <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                Triggered Risk Indicators ({selectedAnalysis.indicators.length})
              </h3>
              {selectedAnalysis.indicators.length === 0 ? (
                <div className="mt-4 flex items-center gap-2.5 rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-3 text-xs text-emerald-200">
                  <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
                  <span>No suspicious lexical, redirect, or threat-intel indicators matched.</span>
                </div>
              ) : (
                <ul className="mt-4 space-y-2.5">
                  {selectedAnalysis.indicators.map((ind) => (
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
            </Card>

            <Card>
              <div className="flex items-center justify-between">
                <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                  SSRF-Guarded Redirect Trace
                </h3>
                <Badge
                  tone={
                    selectedAnalysis.network_status === "blocked_ssrf"
                      ? "red"
                      : selectedAnalysis.network_status === "ok"
                        ? "emerald"
                        : "neutral"
                  }
                >
                  {selectedAnalysis.network_status}
                </Badge>
              </div>
              {selectedAnalysis.redirect_chain.length === 0 ? (
                <p className="mt-4 text-xs text-slate-400">
                  Network redirect probing was skipped or no HTTP hops were recorded.
                </p>
              ) : (
                <ol className="mt-4 space-y-2.5">
                  {selectedAnalysis.redirect_chain.map((hop) => (
                    <li
                      key={hop.step}
                      className="rounded-xl border border-slate-800/80 bg-[#06070a] p-3 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[11px] text-slate-400">
                          Hop #{hop.step}
                        </span>
                        {hop.blocked_reason ? (
                          <Badge tone="red">
                            <ShieldAlert className="h-3 w-3" />
                            <span>Blocked</span>
                          </Badge>
                        ) : hop.status_code ? (
                          <Badge tone={hop.status_code >= 300 && hop.status_code < 400 ? "amber" : "emerald"}>
                            HTTP {hop.status_code}
                          </Badge>
                        ) : (
                          <Badge tone="neutral">Unreachable</Badge>
                        )}
                      </div>
                      <p className="mt-1 truncate font-mono text-[11px] text-slate-200">
                        {hop.url}
                      </p>
                      {hop.location ? (
                        <p className="mt-1 flex items-center gap-1 truncate font-mono text-[11px] text-sky-300">
                          <ArrowRight className="h-3 w-3 shrink-0" />
                          <span>{hop.location}</span>
                        </p>
                      ) : null}
                      {hop.blocked_reason ? (
                        <p className="mt-1 flex items-center gap-1 text-[11px] text-rose-300">
                          <AlertTriangle className="h-3 w-3 shrink-0" />
                          <span>{hop.blocked_reason}</span>
                        </p>
                      ) : null}
                    </li>
                  ))}
                </ol>
              )}
            </Card>
          </div>
        </div>
      ) : null}

      {/* Workspace Scan History */}
      <Card>
        <div className="flex flex-col gap-3 border-b border-slate-800/80 pb-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-2">
            <Clock className="h-4 w-4 text-slate-400" />
            <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
              Recent Workspace URL Scans
            </h3>
          </div>

          <select
            aria-label="Filter URL history by classification"
            value={historyFilter}
            onChange={(e) => {
              setHistoryFilter(e.target.value as ThreatClassification | "");
              setHistoryPage(1);
            }}
            className="rounded-xl border border-slate-800 bg-[#06070a] px-3 py-1.5 text-xs text-slate-200"
          >
            <option value="">All Classifications</option>
            <option value="benign">Benign</option>
            <option value="suspicious">Suspicious</option>
            <option value="malicious">Malicious</option>
          </select>
        </div>

        {loadingHistory ? (
          <SkeletonTable rows={4} />
        ) : history.length === 0 ? (
          <p className="py-6 text-xs text-slate-400">
            No URL analyses recorded yet in this workspace. Submit a URL above to begin.
          </p>
        ) : (
          <div className="mt-4 divide-y divide-slate-800/70">
            {history.map((item) => (
              <div
                key={item.id}
                className="flex flex-col gap-2 py-3 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={CLASSIFICATION_TONE[item.classification]}>
                      {item.classification} · {item.risk_score}
                    </Badge>
                    <span className="font-mono text-xs text-slate-200">
                      {item.registered_domain}
                    </span>
                    <span className="font-mono text-[11px] text-slate-500">
                      {new Date(item.created_at).toLocaleString()}
                    </span>
                  </div>
                  <p className="mt-1 truncate font-mono text-[11px] text-slate-400">
                    {item.normalized_url}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => void handleOpenHistoryItem(item.id)}
                  className="inline-flex shrink-0 items-center gap-1.5 self-start rounded-lg border border-slate-800 bg-[#06070a] px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-emerald-500/40 hover:text-emerald-300 sm:self-center"
                >
                  <span>Inspect</span>
                  <ExternalLink className="h-3 w-3" />
                </button>
              </div>
            ))}
          </div>
        )}

        {totalPages > 1 ? (
          <div className="mt-4 flex items-center justify-between border-t border-slate-800/80 pt-3 text-xs text-slate-400">
            <span>
              Page {historyPage} of {totalPages}
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={historyPage <= 1}
                onClick={() => setHistoryPage((p) => Math.max(1, p - 1))}
                className="rounded-lg border border-slate-800 px-3 py-1 text-slate-200 disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={historyPage >= totalPages}
                onClick={() => setHistoryPage((p) => p + 1)}
                className="rounded-lg border border-slate-800 px-3 py-1 text-slate-200 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        ) : null}
      </Card>
    </div>
  );
}
