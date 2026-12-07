import { Bot, Check, Copy, RotateCcw, Send, ShieldCheck, Sparkles } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";
import { StatusBanner } from "../../components/ui/StatusBanner";
import {
  ApiClientError,
  assistantApi,
  emailAnalyzerApi,
  fileAnalyzerApi,
  incidentsApi,
  loginAnalyzerApi,
  urlAnalyzerApi,
} from "../../lib/api";
import { cn } from "../../lib/cn";
import type {
  AssistantChatResponse,
  AssistantCitation,
  AssistantGroundingTarget,
  AssistantHistoryTurn,
} from "../../types/intelligence";

interface AiAssistantWorkspaceProps {
  initialContext?: AssistantGroundingTarget | null;
}

interface ContextOption {
  id: string;
  label: string;
}

interface ChatEntry {
  id: string;
  role: "user" | "assistant";
  content: string;
  mode?: "llm" | "deterministic_fallback";
  model?: string;
  citations?: AssistantCitation[];
  recommendedSteps?: string[];
}

const SUGGESTED_PROMPTS = [
  "Summarize the current workspace posture and highest-risk findings.",
  "Explain why the selected scan or incident was flagged.",
  "What immediate remediation steps should I take for phishing or login anomalies?",
];

export function AiAssistantWorkspace({ initialContext }: AiAssistantWorkspaceProps) {
  const [contextType, setContextType] = useState<
    "workspace" | "url" | "file" | "email" | "login" | "incident"
  >("workspace");
  const [contextId, setContextId] = useState<string>("");
  const [optionsByType, setOptionsByType] = useState<Record<string, ContextOption[]>>({
    url: [],
    file: [],
    email: [],
    login: [],
    incident: [],
  });

  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatEntry[]>([
    {
      id: "welcome",
      role: "assistant",
      content:
        "I am ShadowTrace AI Security Assistant. Select your workspace or a specific persisted scan/incident/login batch to ask grounded questions about risk scores, IOC evidence, and defensive remediation.",
      mode: "deterministic_fallback",
      model: "shadowtrace-rule-engine-v1",
    },
  ]);

  useEffect(() => {
    if (initialContext) {
      setContextType(initialContext.contextType);
      setContextId(initialContext.contextId ?? "");
    }
  }, [initialContext]);

  useEffect(() => {
    let active = true;
    async function loadRecentEntities() {
      try {
        const [urls, files, emails, logins, incs] = await Promise.all([
          urlAnalyzerApi.getHistory({ page: 1, pageSize: 10 }),
          fileAnalyzerApi.getHistory({ page: 1, pageSize: 10 }),
          emailAnalyzerApi.getHistory({ page: 1, pageSize: 10 }),
          loginAnalyzerApi.getBatches(10).catch(() => ({ batches: [] })),
          incidentsApi.list({ page: 1, pageSize: 10 }),
        ]);
        if (!active) {
          return;
        }
        setOptionsByType({
          url: (urls?.items ?? []).map((u) => ({
            id: u.id,
            label: `${u.registered_domain} (${u.classification} ${u.risk_score}/100)`,
          })),
          file: (files?.items ?? []).map((f) => ({
            id: f.id,
            label: `${f.sanitized_filename} (${f.classification} ${f.risk_score}/100)`,
          })),
          email: (emails?.items ?? []).map((e) => ({
            id: e.id,
            label: `${e.subject ?? e.sender_email ?? "Email"} (${e.classification} ${e.risk_score}/100)`,
          })),
          login: (logins?.batches ?? []).map((b) => ({
            id: b.import_batch_id,
            label: `Batch ${b.import_batch_id.slice(0, 8)} (${b.anomalous_events}/${b.total_events} anomalous)`,
          })),
          incident: (incs?.items ?? []).map((i) => ({
            id: i.id,
            label: `${i.title} (${i.severity.toUpperCase()})`,
          })),
        });
      } catch {
        // Optional context preload
      }
    }
    void loadRecentEntities();
    return () => {
      active = false;
    };
  }, []);

  async function sendMessage(text: string) {
    const trimmed = text.trim();
    if (trimmed.length < 2 || sending) {
      return;
    }
    setError(null);

    const userMsg: ChatEntry = {
      id: `u-${Date.now()}`,
      role: "user",
      content: trimmed,
    };
    const nextHistory: AssistantHistoryTurn[] = messages
      .filter((m) => m.id !== "welcome")
      .slice(-8)
      .map((m) => ({ role: m.role, content: m.content }));

    setMessages((prev) => [...prev, userMsg]);
    setInput("");
    setSending(true);

    try {
      const res: AssistantChatResponse = await assistantApi.chat({
        message: trimmed,
        context_type: contextType,
        context_id: contextType === "workspace" || !contextId ? null : contextId,
        history: nextHistory,
      });

      setMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: "assistant",
          content: res.reply,
          mode: res.mode,
          model: res.model,
          citations: res.citations,
          recommendedSteps: res.recommended_steps,
        },
      ]);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Assistant request failed.");
    } finally {
      setSending(false);
    }
  }

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    void sendMessage(input);
  }

  const activeOptions = contextType === "workspace" ? [] : (optionsByType[contextType] ?? []);

  return (
    <div className="space-y-6">
      <Card elevated>
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="emerald">Phase 8 Active</Badge>
              <Badge tone="blue">Grounded Telemetry + Offline Rule Engine</Badge>
            </div>
            <h2 className="mt-2 font-[var(--font-display)] text-2xl font-semibold tracking-tight text-slate-50">
              AI Security Assistant
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Explains scan verdicts, IOC evidence, and incident response playbooks strictly
              grounded in persisted workspace telemetry. Uses server-side LLM when configured or
              deterministic local security reasoning offline.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              aria-label="Grounding context type"
              value={contextType}
              onChange={(e) => {
                const nextType = e.target.value as
                  | "workspace"
                  | "url"
                  | "file"
                  | "email"
                  | "login"
                  | "incident";
                setContextType(nextType);
                setContextId(optionsByType[nextType]?.[0]?.id ?? "");
              }}
              className="rounded-xl border border-slate-800 bg-[#06070a] px-3 py-2 text-slate-200"
            >
              <option value="workspace">Workspace Overview</option>
              <option value="incident">Security Incident</option>
              <option value="url">URL Analysis</option>
              <option value="file">File Analysis</option>
              <option value="email">Email Analysis</option>
              <option value="login">Login Batch</option>
            </select>

            <button
              type="button"
              onClick={() =>
                setMessages((prev) => prev.slice(0, 1))
              }
              title="Reset conversation"
              className="inline-flex items-center gap-1 rounded-xl border border-slate-800 bg-[#06070a] px-2.5 py-2 text-slate-300 hover:border-slate-700"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>Clear</span>
            </button>

            {activeOptions.length > 0 ? (
              <select
                aria-label="Specific record to ground"
                value={contextId}
                onChange={(e) => setContextId(e.target.value)}
                className="max-w-[260px] rounded-xl border border-slate-800 bg-[#06070a] px-3 py-2 text-slate-200"
              >
                {activeOptions.map((opt) => (
                  <option key={opt.id} value={opt.id}>
                    {opt.label}
                  </option>
                ))}
              </select>
            ) : null}
          </div>
        </div>

        <div className="mt-4 flex flex-wrap gap-2">
          {SUGGESTED_PROMPTS.map((prompt) => (
            <button
              key={prompt}
              type="button"
              disabled={sending}
              onClick={() => void sendMessage(prompt)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-800 bg-[#06070a] px-3 py-1.5 text-[11px] text-slate-300 transition hover:border-emerald-500/40 hover:text-emerald-300"
            >
              <Sparkles className="h-3 w-3 text-emerald-400" />
              <span>{prompt}</span>
            </button>
          ))}
        </div>
      </Card>

      {error ? (
        <StatusBanner variant="error" title="Assistant Notice" description={error} />
      ) : null}

      <Card>
        <div className="max-h-[460px] space-y-4 overflow-y-auto pr-1">
          {messages.map((msg) => (
            <div
              key={msg.id}
              className={cn(
                "rounded-2xl border p-4 text-xs",
                msg.role === "user"
                  ? "ml-auto max-w-2xl border-emerald-500/30 bg-emerald-500/8 text-slate-100"
                  : "mr-auto max-w-3xl border-slate-800 bg-[#06070a] text-slate-200",
              )}
            >
              <div className="mb-2 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-semibold text-slate-200">
                  {msg.role === "assistant" ? (
                    <Bot className="h-4 w-4 text-sky-400" />
                  ) : (
                    <ShieldCheck className="h-4 w-4 text-emerald-400" />
                  )}
                  <span>{msg.role === "assistant" ? "ShadowTrace Assistant" : "You"}</span>
                </div>
                <div className="flex items-center gap-1.5">
                  {msg.mode ? (
                    <Badge tone={msg.mode === "llm" ? "emerald" : "blue"}>
                      {msg.mode === "llm" ? `LLM · ${msg.model}` : "Rule Engine Fallback"}
                    </Badge>
                  ) : null}
                  {msg.role === "assistant" && msg.id !== "welcome" ? (
                    <button
                      type="button"
                      onClick={() => {
                        void navigator.clipboard?.writeText(msg.content).catch(() => {});
                        setCopiedId(msg.id);
                        window.setTimeout(() => setCopiedId(null), 1500);
                      }}
                      className="rounded-lg border border-slate-800 px-2 py-0.5 text-[10px] text-slate-300 hover:border-slate-700"
                    >
                      {copiedId === msg.id ? (
                        <Check className="inline h-3 w-3 text-emerald-400" />
                      ) : (
                        <Copy className="inline h-3 w-3" />
                      )}
                    </button>
                  ) : null}
                </div>
              </div>

              <p className="whitespace-pre-wrap leading-relaxed">{msg.content}</p>

              {msg.recommendedSteps && msg.recommendedSteps.length > 0 ? (
                <div className="mt-3 space-y-1 border-t border-slate-800/80 pt-3">
                  <p className="text-[10px] font-semibold uppercase tracking-wider text-emerald-400">
                    Recommended Remediation
                  </p>
                  <ul className="list-disc space-y-0.5 pl-4 text-[11px] text-slate-300">
                    {msg.recommendedSteps.map((step) => (
                      <li key={step}>{step}</li>
                    ))}
                  </ul>
                </div>
              ) : null}

              {msg.citations && msg.citations.length > 0 ? (
                <div className="mt-3 space-y-1.5 border-t border-slate-800/80 pt-3">
                  <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    Grounded Workspace Citations
                  </p>
                  <div className="grid gap-1.5 sm:grid-cols-2">
                    {msg.citations.map((cite) => (
                      <div
                        key={`${cite.record_type}-${cite.record_id}`}
                        className="rounded-lg border border-slate-800 bg-[#0d1017] px-2.5 py-2"
                      >
                        <p className="truncate font-mono text-[11px] font-medium text-sky-300">
                          {cite.label}
                        </p>
                        <p className="mt-0.5 line-clamp-2 text-[10px] text-slate-400">
                          {cite.detail}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}
            </div>
          ))}
        </div>

        <form onSubmit={handleSubmit} className="mt-4 flex gap-2 border-t border-slate-800 pt-4">
          <input
            type="text"
            aria-label="Ask AI Security Assistant"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            disabled={sending}
            placeholder="Ask about risk indicators, SPF/DKIM failures, login anomalies, or containment steps..."
            className="flex-1 rounded-xl border border-slate-800 bg-[#06070a] px-4 py-2.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none"
          />
          <button
            type="submit"
            disabled={sending || input.trim().length < 2}
            className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2.5 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
          >
            <Send className="h-3.5 w-3.5" />
            <span>{sending ? "Thinking..." : "Send"}</span>
          </button>
        </form>
      </Card>
    </div>
  );
}
