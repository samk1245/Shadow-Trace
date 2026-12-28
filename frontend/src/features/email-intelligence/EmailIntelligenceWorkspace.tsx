import { motion, useReducedMotion } from "framer-motion";
import {
  AlertTriangle,
  Bookmark,
  BookmarkCheck,
  Bot,
  Download,
  ExternalLink,
  Globe,
  Mail,
  MailWarning,
  Search,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { TextReveal } from "../../components/ui/AnimatedText";
import { Badge } from "../../components/ui/Badge";
import { Card, ExpandableCard } from "../../components/ui/Card";
import { SkeletonTable } from "../../components/ui/MotionPrimitives";
import { StatusBanner } from "../../components/ui/StatusBanner";
import { ApiClientError, activityApi, emailAnalyzerApi } from "../../lib/api";
import { cn } from "../../lib/cn";
import { downloadCsvFile } from "../../lib/csv";
import { useEvidenceVault } from "../../lib/investigationStore";
import type { EmailAnalysisListItem, EmailAnalysisResponse } from "../../types/analyses";
import type { RoleName } from "../../types/auth";
import type { RecordFocusTarget } from "../../types/intelligence";
import type { ThreatClassification } from "../../types/urlAnalysis";

interface EmailIntelligenceWorkspaceProps {
  activeRole: RoleName;
  workspaceId?: string;
  focusRecord?: RecordFocusTarget | null;
  onAskAi?: (analysisId: string) => void;
  onInspectUrl?: (url: string) => void;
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

function authTone(status: string): "emerald" | "red" | "orange" | "neutral" {
  if (status === "pass") {
    return "emerald";
  }
  if (status === "fail") {
    return "red";
  }
  if (status === "softfail") {
    return "orange";
  }
  return "neutral";
}

const SAMPLE_PHISH_RAW = `From: "PayPal Security Center" <alerts@mail-verify-portal.tk>
Reply-To: billing-recovery@proton.me
Return-Path: <bounce@untrusted-relay.xyz>
Subject: URGENT: Your PayPal account is suspended - verify within 24 hours
Authentication-Results: mx.shadowtrace.example; spf=fail; dkim=fail; dmarc=fail
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Unauthorized access detected. Immediate action required within 24 hours.</p>
<p>Verify here: <a href="http://paypal.com.verify-account.tk/login/confirm">https://www.paypal.com/security/verify</a></p>
<p>Statement attached: invoice_statement.pdf.exe</p>
</body></html>`;

const SAMPLE_LEGIT_RAW = `From: "GitHub Security" <noreply@github.com>
Reply-To: noreply@github.com
Return-Path: <noreply@github.com>
Subject: [GitHub] A new SSH public key was added to your account
Authentication-Results: mx.shadowtrace.example; spf=pass; dkim=pass; dmarc=pass
Content-Type: text/plain; charset="utf-8"

Hello developer,
A new SSH public key was added to your GitHub account. You can review your authorized keys at https://github.com/settings/keys.`;

export function EmailIntelligenceWorkspace({
  activeRole,
  workspaceId = "",
  focusRecord,
  onAskAi,
  onInspectUrl,
}: EmailIntelligenceWorkspaceProps) {
  const prefersReduced = useReducedMotion();
  const { bookmarkEvidence, isBookmarked } = useEvidenceVault(workspaceId);
  const emlInputRef = useRef<HTMLInputElement | null>(null);
  const [mode, setMode] = useState<"paste" | "eml">("paste");
  const [rawEmail, setRawEmail] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [analysis, setAnalysis] = useState<EmailAnalysisResponse | null>(null);
  const [history, setHistory] = useState<EmailAnalysisListItem[]>([]);
  const [historyFilter, setHistoryFilter] = useState<ThreatClassification | "">("");
  const [historyQuery, setHistoryQuery] = useState("");
  const [historySortBy, setHistorySortBy] = useState<"created_at" | "risk_score">("created_at");
  const [historySortDir, setHistorySortDir] = useState<"asc" | "desc">("desc");
  const [historyPage, setHistoryPage] = useState(1);
  const [totalPages, setTotalPages] = useState(0);
  const [loadingHistory, setLoadingHistory] = useState(true);

  const canAnalyze = activeRole !== "viewer";

  const loadHistory = useCallback(async () => {
    setLoadingHistory(true);
    try {
      const data = await emailAnalyzerApi.getHistory({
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
      setError(err instanceof ApiClientError ? err.message : "Failed to load email history.");
    } finally {
      setLoadingHistory(false);
    }
  }, [historyFilter, historyPage, historyQuery, historySortBy, historySortDir]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  async function handleAnalyzePaste(event: FormEvent) {
    event.preventDefault();
    if (!canAnalyze || !rawEmail.trim()) {
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      const res = await emailAnalyzerApi.analyzePaste(rawEmail);
      setAnalysis(res);
      setHistoryPage(1);
      await loadHistory();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Email inspection failed.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleEmlUpload(file: File) {
    if (!canAnalyze) {
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      const res = await emailAnalyzerApi.analyzeEml(file);
      setAnalysis(res);
      setHistoryPage(1);
      await loadHistory();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "EML upload analysis failed.");
    } finally {
      setSubmitting(false);
    }
  }

  const handleSelectHistory = useCallback(async (id: string) => {
    setError(null);
    try {
      const detail = await emailAnalyzerApi.getDetail(id);
      setAnalysis(detail);
      void activityApi
        .recordRecentAccess({
          entity_type: "email",
          entity_id: detail.id,
          title: detail.subject || detail.sender_email || "Email Analysis",
          subtitle: `Sender ${detail.sender_email || "unknown"} · Risk ${detail.risk_score}/100`,
          verdict_or_severity: detail.classification,
        })
        .catch(() => {});
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to retrieve email detail.");
    }
  }, []);

  useEffect(() => {
    if (focusRecord?.id) {
      void handleSelectHistory(focusRecord.id);
    }
  }, [focusRecord, handleSelectHistory]);

  return (
    <div className="space-y-8">
      {/* Header & Raw/EML Ingestion */}
      <section className="space-y-5 border-b border-slate-800/80 pb-7">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
          <div className="space-y-2">
            <div className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.18em] text-emerald-300">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
              <span>Static RFC-5322 & EML Parser</span>
            </div>
            <TextReveal
              as="h2"
              text="Email Phishing Intelligence"
              accent="emerald-lime"
              variant="slide-right"
              className="font-[var(--font-display)] text-2xl font-bold tracking-tight sm:text-3xl"
            />
            <p className="max-w-2xl text-xs leading-relaxed text-slate-400">
              Evaluates SPF/DKIM/DMARC headers, From vs Reply-To spoofing, deceptive HTML anchor
              links, and social-engineering urgency without executing active HTML scripts.
            </p>
          </div>

          <div className="inline-flex self-start rounded-lg border border-slate-800 bg-[#070a10] p-1 text-xs">
            <button
              type="button"
              onClick={() => setMode("paste")}
              className={cn(
                "rounded-md px-3.5 py-1.5 font-medium transition",
                mode === "paste"
                  ? "bg-emerald-500 text-slate-950"
                  : "text-slate-400 hover:text-slate-200",
              )}
            >
              Paste Raw Email
            </button>
            <button
              type="button"
              onClick={() => setMode("eml")}
              className={cn(
                "rounded-md px-3.5 py-1.5 font-medium transition",
                mode === "eml"
                  ? "bg-emerald-500 text-slate-950"
                  : "text-slate-400 hover:text-slate-200",
              )}
            >
              Upload .EML File
            </button>
          </div>
        </div>

        {mode === "paste" ? (
          <form onSubmit={(e) => void handleAnalyzePaste(e)} className="space-y-3">
            <textarea
              id="email-raw-input"
              aria-label="Raw email headers and message content"
              rows={7}
              required
              disabled={!canAnalyze || submitting}
              value={rawEmail}
              onChange={(e) => setRawEmail(e.target.value)}
              placeholder="Paste raw RFC-5322 email headers & body, or suspicious message text..."
              className="w-full rounded-lg border border-slate-700/80 bg-[#070b12] p-3.5 font-mono text-xs leading-relaxed text-slate-100 placeholder:text-slate-600 focus:border-emerald-400/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/15 disabled:opacity-50"
            />
            <div className="flex flex-wrap items-center justify-between gap-3">
              {canAnalyze ? (
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-mono text-[11px] text-slate-500">Samples:</span>
                  <button
                    type="button"
                    onClick={() => setRawEmail(SAMPLE_PHISH_RAW)}
                    className="rounded-md border border-orange-500/30 bg-orange-500/8 px-2.5 py-1 font-mono text-[11px] text-orange-300 transition hover:border-orange-400/60"
                  >
                    Phishing Spoof Lure
                  </button>
                  <button
                    type="button"
                    onClick={() => setRawEmail(SAMPLE_LEGIT_RAW)}
                    className="rounded-md border border-slate-800 bg-[#080c13] px-2.5 py-1 font-mono text-[11px] text-emerald-300 transition hover:border-emerald-500/40"
                  >
                    Legitimate GitHub Notice
                  </button>
                </div>
              ) : (
                <span className="text-xs text-orange-300">
                  Viewer role is read-only. Analyst role or higher required.
                </span>
              )}

              <button
                type="submit"
                disabled={!canAnalyze || submitting || rawEmail.trim().length < 10}
                className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-5 py-2.5 text-xs font-bold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
              >
                <MailWarning className="h-4 w-4" />
                <span>{submitting ? "Inspecting..." : "Analyze Email"}</span>
              </button>
            </div>
          </form>
        ) : (
          <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-700/80 bg-[#070b12] px-6 py-9 text-center">
            <Mail className="h-8 w-8 text-cyan-400" />
            <p className="mt-2.5 font-[var(--font-display)] text-sm font-semibold text-slate-100">
              Upload a `.eml` or `.txt` RFC-5322 message file
            </p>
            <p className="mt-1 font-mono text-[11px] text-slate-400">
              Attachments and HTML scripts are never opened or executed.
            </p>
            <input
              ref={emlInputRef}
              id="eml-upload-input"
              type="file"
              accept=".eml,.txt,.msg"
              disabled={!canAnalyze || submitting}
              onChange={(e) => {
                const chosen = e.target.files?.[0];
                if (chosen) {
                  void handleEmlUpload(chosen);
                }
                e.target.value = "";
              }}
              className="hidden"
            />
            <button
              type="button"
              disabled={!canAnalyze || submitting}
              onClick={() => emlInputRef.current?.click()}
              className="mt-4 inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-bold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
            >
              <Upload className="h-4 w-4" />
              <span>{submitting ? "Parsing EML..." : "Select .EML File"}</span>
            </button>
          </div>
        )}
      </section>

      {error ? (
        <StatusBanner variant="error" title="Email Analysis Notice" description={error} />
      ) : null}

      {analysis ? (
        <motion.div
          key={analysis.id}
          initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.24, ease: [0.22, 1, 0.36, 1] }}
          className="space-y-6"
        >
            {/* Header & Auth Matrix */}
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
                    <button
                      type="button"
                      onClick={() =>
                        bookmarkEvidence({
                          entityType: "email",
                          entityId: analysis.id,
                          title: analysis.subject ?? analysis.sender_email ?? "Email Analysis",
                          subtitle: `From ${analysis.sender_email ?? "unknown"} · SPF=${analysis.spf_status} DMARC=${analysis.dmarc_status}`,
                          severityOrVerdict: analysis.classification,
                        })
                      }
                      className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-[#06090f] px-2.5 py-0.5 text-[11px] font-medium text-cyan-300 hover:border-cyan-400/40"
                    >
                      {isBookmarked("email", analysis.id) ? (
                        <BookmarkCheck className="h-3 w-3" />
                      ) : (
                        <Bookmark className="h-3 w-3" />
                      )}
                      <span>{isBookmarked("email", analysis.id) ? "Bookmarked" : "Bookmark"}</span>
                    </button>
                  </div>

                  <h3 className="truncate font-[var(--font-display)] text-lg font-bold text-slate-50">
                    {analysis.subject ?? "(No Subject Header)"}
                  </h3>

                  <div className="flex flex-wrap gap-x-5 gap-y-1 font-mono text-xs text-slate-400">
                    <span>
                      From:{" "}
                      <span className="text-slate-200">
                        {analysis.sender_display_name ? `${analysis.sender_display_name} ` : ""}
                        &lt;{analysis.sender_email ?? "unknown"}&gt;
                      </span>
                    </span>
                    {analysis.reply_to_email ? (
                      <span>
                        Reply-To: <span className="text-orange-300">{analysis.reply_to_email}</span>
                      </span>
                    ) : null}
                    {analysis.return_path ? (
                      <span>
                        Return-Path: <span className="text-slate-300">{analysis.return_path}</span>
                      </span>
                    ) : null}
                  </div>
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
                      Phish Risk
                    </div>
                  </div>
                </div>
              </div>

              {/* SPF / DKIM / DMARC 3-Cell Auth Strip */}
              <div className="mt-5 grid grid-cols-3 divide-x divide-slate-800/80 rounded-lg border border-slate-800/80 bg-[#06090f]">
                {[
                  { protocol: "SPF", status: analysis.spf_status },
                  { protocol: "DKIM", status: analysis.dkim_status },
                  { protocol: "DMARC", status: analysis.dmarc_status },
                ].map((row) => (
                  <div key={row.protocol} className="flex items-center justify-between px-4 py-2.5">
                    <span className="font-mono text-[11px] font-semibold text-slate-400">
                      {row.protocol}
                    </span>
                    <Badge tone={authTone(row.status)}>{row.status}</Badge>
                  </div>
                ))}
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

            <div className="grid gap-6 lg:grid-cols-2">
              <div className="space-y-3">
                <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                  Triggered Phishing Indicators ({analysis.indicators.length})
                </h3>
                {analysis.indicators.length === 0 ? (
                  <div className="flex items-center gap-2.5 rounded-xl border border-emerald-500/25 bg-emerald-500/6 p-4 text-xs text-emerald-200">
                    <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
                    <span>No spoofing, authentication failure, or social engineering cues found.</span>
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {analysis.indicators.map((ind, idx) => (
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
                    ))}
                  </div>
                )}
              </div>

              <div className="st-panel rounded-xl p-5">
                <h3 className="border-b border-slate-800/80 pb-3 font-[var(--font-display)] text-sm font-semibold text-slate-100">
                  Extracted Links ({analysis.url_findings.length}) & Attachments (
                  {analysis.attachment_mentions.length})
                </h3>

                <div className="mt-4 space-y-3">
                  {analysis.url_findings.length === 0 ? (
                    <p className="text-xs text-slate-400">
                      No HTTP/HTTPS URLs extracted from this message.
                    </p>
                  ) : (
                    <ul className="divide-y divide-slate-800/70">
                      {analysis.url_findings.map((link) => (
                        <li key={link.url} className="py-3 text-xs first:pt-0 last:pb-0">
                          <div className="flex items-center justify-between gap-2">
                            <span className="inline-flex items-center gap-1.5 truncate font-mono text-cyan-300">
                              <ExternalLink className="h-3.5 w-3.5 shrink-0" />
                              <span className="truncate">{link.url}</span>
                            </span>
                            <div className="flex shrink-0 items-center gap-1.5">
                              <Badge tone={CLASSIFICATION_TONE[link.risk_hint]}>{link.risk_hint}</Badge>
                              {onInspectUrl ? (
                                <button
                                  type="button"
                                  onClick={() => onInspectUrl(link.url)}
                                  className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-[#0b1018] px-2 py-0.5 text-[10px] font-medium text-emerald-300 hover:border-emerald-500/40"
                                >
                                  <Globe className="h-3 w-3" />
                                  <span>Pivot to URL Lab</span>
                                </button>
                              ) : null}
                            </div>
                          </div>
                          {link.deceptive_anchor_text ? (
                            <p className="mt-1 text-[11px] text-rose-300">
                              Deceptive anchor text: &ldquo;{link.deceptive_anchor_text}&rdquo;
                            </p>
                          ) : null}
                          {link.reasons.length > 0 ? (
                            <p className="mt-1 text-[11px] text-slate-400">
                              {link.reasons.join(" · ")}
                            </p>
                          ) : null}
                        </li>
                      ))}
                    </ul>
                  )}

                  {analysis.attachment_mentions.length > 0 ? (
                    <div className="border-t border-slate-800/75 pt-3">
                      <div className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                        Referenced Attachments
                      </div>
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {analysis.attachment_mentions.map((att) => (
                          <Badge key={att} tone="orange">
                            {att}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  ) : null}
                </div>
              </div>
            </div>
          </motion.div>
        ) : null}

      <div className="st-panel rounded-xl p-5">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
              Email Phishing Scan History
            </h3>
            <p className="text-xs text-slate-400">
              Persisted email evaluations scoped to the active workspace.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <div className="relative">
              <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-500" />
              <input
                type="text"
                aria-label="Search email scan history"
                value={historyQuery}
                onChange={(e) => {
                  setHistoryQuery(e.target.value);
                  setHistoryPage(1);
                }}
                placeholder="Search sender or subject..."
                className="w-44 rounded-lg border border-slate-800 bg-[#06090f] py-1.5 pr-2.5 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/50 focus:outline-none"
              />
            </div>
            <select
              aria-label="Filter email history by classification"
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
              aria-label="Sort email history by"
              value={historySortBy}
              onChange={(e) => {
                setHistorySortBy(e.target.value as "created_at" | "risk_score");
                setHistoryPage(1);
              }}
              className="rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none"
            >
              <option value="created_at">Sort: Date</option>
              <option value="risk_score">Sort: Risk Score</option>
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
                  "shadowtrace-email-history.csv",
                  ["Sender", "Subject", "SPF", "DKIM", "DMARC", "Classification", "Risk Score", "Created At"],
                  history.map((h) => [
                    h.sender_email ?? "",
                    h.subject ?? "",
                    h.spf_status,
                    h.dkim_status,
                    h.dmarc_status,
                    h.classification,
                    h.risk_score,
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
              <span>No email analyses recorded yet.</span>
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="st-sticky-thead border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="py-2 pr-3">Sender</th>
                  <th className="py-2 pr-3">Subject</th>
                  <th className="py-2 pr-3">Auth</th>
                  <th className="py-2 pr-3">Verdict</th>
                  <th className="py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {history.map((item) => (
                  <tr key={item.id} className="transition-colors hover:bg-slate-900/40">
                    <td className="py-2.5 pr-3 font-mono text-slate-200">
                      {item.sender_email ?? "(pasted text)"}
                    </td>
                    <td className="max-w-[260px] truncate py-2.5 pr-3 text-slate-300">
                      {item.subject ?? "No subject"}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400">
                      {item.spf_status}/{item.dkim_status}/{item.dmarc_status}
                    </td>
                    <td className="py-2.5 pr-3">
                      <Badge tone={CLASSIFICATION_TONE[item.classification]}>
                        {item.classification} ({item.risk_score})
                      </Badge>
                    </td>
                    <td className="py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => void handleSelectHistory(item.id)}
                        className="rounded-md border border-slate-800 bg-[#06090f] px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:border-cyan-400/40"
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
