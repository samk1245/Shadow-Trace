import {
  AlertTriangle,
  Bookmark,
  BookmarkCheck,
  Bot,
  ExternalLink,
  Globe,
  Mail,
  MailWarning,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";
import { SkeletonTable } from "../../components/ui/MotionPrimitives";
import { StatusBanner } from "../../components/ui/StatusBanner";
import { ApiClientError, emailAnalyzerApi } from "../../lib/api";
import { cn } from "../../lib/cn";
import { useEvidenceVault } from "../../lib/investigationStore";
import type { EmailAnalysisListItem, EmailAnalysisResponse } from "../../types/analyses";
import type { RoleName } from "../../types/auth";
import type { ThreatClassification } from "../../types/urlAnalysis";

interface EmailIntelligenceWorkspaceProps {
  activeRole: RoleName;
  workspaceId?: string;
  onAskAi?: (analysisId: string) => void;
  onInspectUrl?: (url: string) => void;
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

function authTone(status: string): "emerald" | "red" | "amber" | "neutral" {
  if (status === "pass") {
    return "emerald";
  }
  if (status === "fail") {
    return "red";
  }
  if (status === "softfail") {
    return "amber";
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
  onAskAi,
  onInspectUrl,
}: EmailIntelligenceWorkspaceProps) {
  const { bookmarkEvidence, isBookmarked } = useEvidenceVault(workspaceId);
  const emlInputRef = useRef<HTMLInputElement | null>(null);
  const [mode, setMode] = useState<"paste" | "eml">("paste");
  const [rawEmail, setRawEmail] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [analysis, setAnalysis] = useState<EmailAnalysisResponse | null>(null);
  const [history, setHistory] = useState<EmailAnalysisListItem[]>([]);
  const [historyFilter, setHistoryFilter] = useState<ThreatClassification | "">("");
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
      });
      setHistory(data.items);
      setTotalPages(data.pagination.total_pages);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load email history.");
    } finally {
      setLoadingHistory(false);
    }
  }, [historyFilter, historyPage]);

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

  async function handleSelectHistory(id: string) {
    setError(null);
    try {
      const detail = await emailAnalyzerApi.getDetail(id);
      setAnalysis(detail);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to retrieve email detail.");
    }
  }

  return (
    <div className="space-y-6">
      <Card elevated>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="emerald">Phase 4 Active</Badge>
              <Badge tone="blue">Static RFC-5322 & EML Parser</Badge>
            </div>
            <h2 className="mt-2 font-[var(--font-display)] text-2xl font-semibold tracking-tight text-slate-50">
              Email Phishing Intelligence
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Evaluates SPF/DKIM/DMARC headers, From vs Reply-To spoofing, deceptive HTML hyperlinks,
              attachment lures, and social-engineering urgency without executing active HTML scripts.
            </p>
          </div>

          <div className="inline-flex rounded-xl border border-slate-800 bg-[#06070a] p-1 text-xs">
            <button
              type="button"
              onClick={() => setMode("paste")}
              className={cn(
                "rounded-lg px-3 py-1.5 font-medium transition",
                mode === "paste" ? "bg-emerald-500 text-slate-950" : "text-slate-400 hover:text-slate-200",
              )}
            >
              Paste Raw Email
            </button>
            <button
              type="button"
              onClick={() => setMode("eml")}
              className={cn(
                "rounded-lg px-3 py-1.5 font-medium transition",
                mode === "eml" ? "bg-emerald-500 text-slate-950" : "text-slate-400 hover:text-slate-200",
              )}
            >
              Upload .EML File
            </button>
          </div>
        </div>

        {mode === "paste" ? (
          <form onSubmit={(e) => void handleAnalyzePaste(e)} className="mt-5 space-y-3">
            <textarea
              id="email-raw-input"
              aria-label="Raw email headers and message content"
              rows={7}
              required
              disabled={!canAnalyze || submitting}
              value={rawEmail}
              onChange={(e) => setRawEmail(e.target.value)}
              placeholder="Paste raw RFC-5322 email headers & body, or suspicious message text..."
              className="w-full rounded-xl border border-slate-800 bg-[#06070a] p-3.5 font-mono text-xs leading-relaxed text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20 disabled:opacity-50"
            />
            <div className="flex flex-wrap items-center justify-between gap-3">
              {canAnalyze ? (
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="text-slate-500">Samples:</span>
                  <button
                    type="button"
                    onClick={() => setRawEmail(SAMPLE_PHISH_RAW)}
                    className="rounded-lg border border-slate-800 bg-[#06070a] px-2.5 py-1 font-mono text-[11px] text-amber-300 hover:border-amber-500/40"
                  >
                    Phishing Spoof Lure
                  </button>
                  <button
                    type="button"
                    onClick={() => setRawEmail(SAMPLE_LEGIT_RAW)}
                    className="rounded-lg border border-slate-800 bg-[#06070a] px-2.5 py-1 font-mono text-[11px] text-emerald-300 hover:border-emerald-500/40"
                  >
                    Legitimate GitHub Notice
                  </button>
                </div>
              ) : (
                <span className="text-xs text-amber-300">
                  Viewer role is read-only. Analyst role or higher required.
                </span>
              )}

              <button
                type="submit"
                disabled={!canAnalyze || submitting || rawEmail.trim().length < 10}
                className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-5 py-2.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
              >
                <MailWarning className="h-4 w-4" />
                <span>{submitting ? "Inspecting..." : "Analyze Email"}</span>
              </button>
            </div>
          </form>
        ) : (
          <div className="mt-5 flex flex-col items-center justify-center rounded-2xl border-2 border-dashed border-slate-800 bg-[#06070a]/90 px-6 py-8 text-center">
            <Mail className="h-8 w-8 text-sky-400" />
            <p className="mt-2 text-sm font-medium text-slate-100">
              Upload a `.eml` or `.txt` RFC-5322 message file
            </p>
            <p className="mt-1 text-xs text-slate-400">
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
              className="mt-4 inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
            >
              <Upload className="h-4 w-4" />
              <span>{submitting ? "Parsing EML..." : "Select .EML File"}</span>
            </button>
          </div>
        )}
      </Card>

      {error ? (
        <StatusBanner variant="error" title="Email Analysis Notice" description={error} />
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
                  <Badge tone={authTone(analysis.spf_status)}>SPF: {analysis.spf_status}</Badge>
                  <Badge tone={authTone(analysis.dkim_status)}>DKIM: {analysis.dkim_status}</Badge>
                  <Badge tone={authTone(analysis.dmarc_status)}>DMARC: {analysis.dmarc_status}</Badge>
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
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-[#06070a] px-2.5 py-0.5 text-[11px] font-medium text-cyan-300 hover:border-cyan-400/40"
                  >
                    {isBookmarked("email", analysis.id) ? (
                      <BookmarkCheck className="h-3 w-3" />
                    ) : (
                      <Bookmark className="h-3 w-3" />
                    )}
                    <span>{isBookmarked("email", analysis.id) ? "Bookmarked" : "Bookmark"}</span>
                  </button>
                </div>
                <h3 className="truncate font-[var(--font-display)] text-lg font-semibold text-slate-100">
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
                      Reply-To: <span className="text-amber-300">{analysis.reply_to_email}</span>
                    </span>
                  ) : null}
                  {analysis.return_path ? (
                    <span>
                      Return-Path: <span className="text-slate-300">{analysis.return_path}</span>
                    </span>
                  ) : null}
                </div>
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
                  <div className="font-semibold text-slate-200">Phish Risk</div>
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
              <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                Triggered Phishing Indicators ({analysis.indicators.length})
              </h3>
              <div className="mt-4">
                {analysis.indicators.length === 0 ? (
                  <div className="flex items-center gap-2.5 rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-3 text-xs text-emerald-200">
                    <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
                    <span>No spoofing, authentication failure, or social engineering cues found.</span>
                  </div>
                ) : (
                  <ul className="space-y-2.5">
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

            <Card>
              <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                Extracted Links ({analysis.url_findings.length}) & Attachments (
                {analysis.attachment_mentions.length})
              </h3>

              <div className="mt-4 space-y-3">
                {analysis.url_findings.length === 0 ? (
                  <p className="rounded-xl border border-slate-800/80 bg-[#06070a] p-3 text-xs text-slate-400">
                    No HTTP/HTTPS URLs extracted from this message.
                  </p>
                ) : (
                  <ul className="space-y-2">
                    {analysis.url_findings.map((link) => (
                      <li
                        key={link.url}
                        className="rounded-xl border border-slate-800/80 bg-[#06070a] p-3 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1.5 truncate font-mono text-sky-300">
                            <ExternalLink className="h-3.5 w-3.5 shrink-0" />
                            <span className="truncate">{link.url}</span>
                          </span>
                          <div className="flex shrink-0 items-center gap-1.5">
                            <Badge tone={CLASSIFICATION_TONE[link.risk_hint]}>{link.risk_hint}</Badge>
                            {onInspectUrl ? (
                              <button
                                type="button"
                                onClick={() => onInspectUrl(link.url)}
                                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-[#0d1017] px-2 py-0.5 text-[10px] font-medium text-emerald-300 hover:border-emerald-500/40"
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
                  <div className="rounded-xl border border-slate-800/80 bg-[#06070a] p-3">
                    <div className="text-[10px] uppercase tracking-wider text-slate-500">
                      Referenced Attachments
                    </div>
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {analysis.attachment_mentions.map((att) => (
                        <Badge key={att} tone="amber">
                          {att}
                        </Badge>
                      ))}
                    </div>
                  </div>
                ) : null}
              </div>
            </Card>
          </div>
        </div>
      ) : null}

      <Card>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h3 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
              Email Phishing Scan History
            </h3>
            <p className="text-xs text-slate-400">
              Persisted email evaluations scoped to the active workspace.
            </p>
          </div>
          <select
            aria-label="Filter email history by classification"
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
                  <tr key={item.id} className="hover:bg-slate-900/40">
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
                        className="rounded-lg border border-slate-800 bg-[#06070a] px-2.5 py-1 text-[11px] font-medium text-sky-300 hover:border-sky-500/40"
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
