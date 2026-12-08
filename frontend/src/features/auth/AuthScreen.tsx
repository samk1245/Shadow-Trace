import { motion, useReducedMotion } from "framer-motion";
import {
  Activity,
  ArrowDown,
  ArrowRight,
  Bot,
  CheckCircle2,
  Database,
  Eye,
  EyeOff,
  FileSearch,
  Globe,
  KeyRound,
  Lock,
  Radar,
  RefreshCw,
  Shield,
  ShieldCheck,
  Sparkles,
  Users,
} from "lucide-react";
import { useState, type FormEvent } from "react";
import { AmbientBackdrop } from "../../components/ui/AmbientBackdrop";
import { ScrollReveal, SlidingPhrases, TextReveal } from "../../components/ui/AnimatedText";
import { Badge } from "../../components/ui/Badge";
import { Card, ExpandableCard } from "../../components/ui/Card";
import { StatusBanner } from "../../components/ui/StatusBanner";
import { ApiClientError, authApi } from "../../lib/api";
import { cn } from "../../lib/cn";
import type { AccountType, AuthResponse } from "../../types/auth";
import type { HealthResponse, ReadinessResponse } from "../../types/system";

interface AuthScreenProps {
  health: HealthResponse | null;
  readiness: ReadinessResponse | null;
  systemError: string | null;
  isCheckingSystem: boolean;
  sessionNotice: string | null;
  onRetrySystem: () => void;
  onAuthenticated: (auth: AuthResponse) => void;
}

const CAPABILITY_CARDS = [
  {
    icon: Globe,
    title: "SSRF-Guarded URL Intelligence",
    badge: "XGBoost + RDAP",
    tone: "emerald" as const,
    summary:
      "Inspects lexical phishing cues, Punycode homographs, RDAP domain age, and multi-hop redirects while blocking private/loopback/metadata targets.",
  },
  {
    icon: FileSearch,
    title: "Zero-Execution Quarantine",
    badge: "Magic Bytes + Entropy",
    tone: "blue" as const,
    summary:
      "Hashes uploads in memory (SHA-256/MD5), catches double extensions, bidi overrides, Office macros, and script payloads without ever executing binaries.",
  },
  {
    icon: Activity,
    title: "Behavioral Login Analytics",
    badge: "Isolation Forest",
    tone: "emerald" as const,
    summary:
      "Scores exported authentication CSV batches for brute-force bursts, off-hours anomalies, credential stuffing, and impossible travel patterns.",
  },
  {
    icon: Radar,
    title: "Cross-Module Threat Graph",
    badge: "3D & 2D Topology",
    tone: "blue" as const,
    summary:
      "Automatically correlates URLs, emails, hashes, and login IPs into triaged incidents, grounded AI briefs, and sanitized ReportLab PDFs.",
  },
];

export function AuthScreen({
  health,
  readiness,
  systemError,
  isCheckingSystem,
  sessionNotice,
  onRetrySystem,
  onAuthenticated,
}: AuthScreenProps) {
  const prefersReduced = useReducedMotion();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [accountType, setAccountType] = useState<AccountType>("individual");
  const [workspaceName, setWorkspaceName] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const hasMinLen = password.length >= 10 && password.length <= 128;
  const hasUpperAndLower = /[A-Z]/.test(password) && /[a-z]/.test(password);
  const hasNumberOrSymbol = /[0-9]|[^A-Za-z0-9]/.test(password);

  const backendReady = systemError ? false : readiness ? readiness.status === "ready" : null;

  function scrollToElement(id: string, focusEmail = false) {
    const el = document.getElementById(id);
    if (el) {
      el.scrollIntoView({ behavior: prefersReduced ? "auto" : "smooth", block: "start" });
    }
    if (focusEmail) {
      window.setTimeout(() => {
        document.getElementById("auth-email")?.focus();
      }, 280);
    }
  }

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setFormError(null);
    setSubmitting(true);

    try {
      if (mode === "login") {
        const result = await authApi.login({ email: email.trim(), password });
        onAuthenticated(result);
      } else {
        const result = await authApi.register({
          email: email.trim(),
          full_name: fullName.trim(),
          password,
          account_type: accountType,
          workspace_name: workspaceName.trim() || undefined,
        });
        onAuthenticated(result);
      }
    } catch (err) {
      setFormError(
        err instanceof ApiClientError
          ? err.message
          : "Authentication request failed. Please try again.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="relative min-h-screen bg-[#05070b] text-slate-100">
      <AmbientBackdrop intensity="hero" />

      <header className="sticky top-0 z-30 border-b border-slate-800/75 bg-[#06090f]/80 backdrop-blur-xl">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-4 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/10 text-emerald-400 shadow-[0_0_24px_-6px_rgba(16,185,129,0.55)]">
              <Shield className="h-4.5 w-4.5" />
            </div>
            <div>
              <span className="font-[var(--font-display)] text-base font-bold tracking-tight text-slate-100">
                ShadowTrace
              </span>
              <span className="ml-2 hidden font-mono text-[10px] uppercase tracking-widest text-cyan-300/90 sm:inline">
                Cyber Threat Intelligence
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <a
              href="#capabilities-showcase"
              onClick={(e) => {
                e.preventDefault();
                scrollToElement("capabilities-showcase");
              }}
              className="hidden rounded-xl px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-slate-800/60 hover:text-emerald-300 md:inline-flex"
            >
              Capabilities
            </a>

            <div className="inline-flex items-center gap-2 rounded-full border border-slate-800 bg-[#070a10] px-3 py-1.5 text-xs">
              <span
                className={cn(
                  "h-2 w-2 rounded-full",
                  backendReady === true && "bg-emerald-400 shadow-[0_0_8px_#34d399]",
                  backendReady === false && "bg-rose-400",
                  backendReady === null && "animate-pulse bg-sky-400",
                )}
              />
              <span className="font-mono text-[11px] text-slate-300">
                {backendReady === true
                  ? "API Ready"
                  : backendReady === false
                    ? "API Offline"
                    : "Checking API"}
              </span>
            </div>

            <button
              type="button"
              onClick={onRetrySystem}
              disabled={isCheckingSystem}
              aria-label="Refresh API status"
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-800 bg-[#101622] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-emerald-500/40 hover:text-emerald-300 disabled:opacity-60"
            >
              <RefreshCw
                className={cn("h-3.5 w-3.5", isCheckingSystem && "animate-spin text-emerald-400")}
              />
              <span className="hidden sm:inline">Probe</span>
            </button>
          </div>
        </div>
      </header>

      <main className="relative z-10 mx-auto max-w-6xl px-4 py-10 sm:px-6 lg:py-14">
        {systemError ? (
          <div className="mb-6">
            <StatusBanner
              variant="error"
              title="Backend Connection Unavailable"
              description={systemError}
              actionLabel="Retry Connection"
              onAction={onRetrySystem}
            />
          </div>
        ) : null}

        {sessionNotice ? (
          <div className="mb-6">
            <StatusBanner
              variant="empty"
              title="Session Notice"
              description={sessionNotice}
            />
          </div>
        ) : null}

        {/* Hero + Zero-Trust Access Grid */}
        <section className="grid gap-10 lg:grid-cols-12 lg:items-center">
          <div className="space-y-6 lg:col-span-6">
            <motion.div
              initial={prefersReduced ? false : { opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.4 }}
              className="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-1.5 text-xs font-medium text-emerald-300"
            >
              <Sparkles className="h-3.5 w-3.5 text-cyan-300" />
              <span>
                {health
                  ? `Platform v${health.version} · ${health.environment.toUpperCase()}`
                  : "Zero-Execution Defensive Intelligence"}
              </span>
            </motion.div>

            <div className="space-y-3">
              <TextReveal
                as="h2"
                text="Autonomous Digital Threat Intelligence, Grounded in Evidence."
                gradient
                splitWords
                className="font-[var(--font-display)] text-3xl leading-[1.12] font-bold tracking-tight sm:text-4xl lg:text-[42px]"
              />
              <div className="min-h-[24px] font-mono text-xs text-cyan-300/95 sm:text-sm">
                <SlidingPhrases
                  phrases={[
                    "SSRF-Guarded URL & Redirect Telemetry",
                    "Zero-Execution File Hash & Entropy Quarantine",
                    "Isolation Forest Login Anomaly Scoring",
                    "Cross-Module IOC Graph & ReportLab PDFs",
                  ]}
                />
              </div>
              <p className="max-w-xl text-sm leading-relaxed text-slate-400">
                Investigate suspicious URLs, files, emails, and authentication logs in one
                workspace-isolated security console backed by explainable ML and strict provenance
                separation.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => scrollToElement("auth-console", true)}
                className="group inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-emerald-500 to-cyan-400 px-5 py-2.5 text-xs font-semibold text-slate-950 shadow-[0_12px_30px_-10px_rgba(16,185,129,0.6)] transition hover:brightness-110 active:scale-[0.98]"
              >
                <span>Launch Console</span>
                <ArrowRight className="h-3.5 w-3.5 transition-transform group-hover:translate-x-0.5" />
              </button>

              <button
                type="button"
                onClick={() => scrollToElement("capabilities-showcase")}
                className="inline-flex items-center gap-2 rounded-xl border border-slate-700/80 bg-[#0d121c]/90 px-4 py-2.5 text-xs font-medium text-slate-200 transition hover:border-cyan-400/40 hover:text-cyan-200"
              >
                <span>Explore Architecture</span>
                <ArrowDown className="h-3.5 w-3.5" />
              </button>
            </div>

            {/* Floating Live Telemetry Micro-Cards */}
            <div className="grid gap-3 pt-2 sm:grid-cols-3">
              <div className="st-glass-subtle st-float-slow rounded-xl px-3.5 py-2.5">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  Identity Layer
                </p>
                <p className="mt-1 font-mono text-xs font-semibold text-emerald-300">
                  Argon2id + JWT
                </p>
              </div>
              <div
                className="st-glass-subtle st-float-slow rounded-xl px-3.5 py-2.5"
                style={{ animationDelay: "1.2s" }}
              >
                <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  Database Probe
                </p>
                <p className="mt-1 truncate font-mono text-xs font-semibold text-cyan-300">
                  {readiness?.database.status ?? "Probing"}
                </p>
              </div>
              <div
                className="st-glass-subtle st-float-slow rounded-xl px-3.5 py-2.5"
                style={{ animationDelay: "2.4s" }}
              >
                <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  Tenant Scope
                </p>
                <p className="mt-1 font-mono text-xs font-semibold text-slate-200">
                  4-Tier RBAC
                </p>
              </div>
            </div>
          </div>

          {/* Zero-Trust Authentication Console */}
          <div id="auth-console" className="lg:col-span-6">
            <Card elevated tilt glow="emerald">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
                <div>
                  <h1 className="font-[var(--font-display)] text-2xl font-semibold tracking-tight text-slate-50">
                    {mode === "login" ? "Sign in to ShadowTrace" : "Create Security Workspace"}
                  </h1>
                  <p className="mt-1 text-xs text-slate-400">
                    {mode === "login"
                      ? "Authenticate with your workspace credentials to access threat consoles."
                      : "Provision an Argon2id-protected account and isolated tenant workspace."}
                  </p>
                </div>

                <div
                  role="tablist"
                  aria-label="Authentication mode"
                  className="inline-flex rounded-xl border border-slate-800 bg-[#06080d] p-1"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={mode === "login"}
                    onClick={() => {
                      setMode("login");
                      setFormError(null);
                    }}
                    className={cn(
                      "rounded-lg px-3 py-1.5 text-xs font-medium transition",
                      mode === "login"
                        ? "bg-emerald-500/15 text-emerald-300"
                        : "text-slate-400 hover:text-slate-200",
                    )}
                  >
                    Sign In
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={mode === "register"}
                    onClick={() => {
                      setMode("register");
                      setFormError(null);
                    }}
                    className={cn(
                      "rounded-lg px-3 py-1.5 text-xs font-medium transition",
                      mode === "register"
                        ? "bg-emerald-500/15 text-emerald-300"
                        : "text-slate-400 hover:text-slate-200",
                    )}
                  >
                    Create Account
                  </button>
                </div>
              </div>

              {formError ? (
                <div className="mt-4">
                  <StatusBanner
                    variant="error"
                    title="Authentication Error"
                    description={formError}
                  />
                </div>
              ) : null}

              <form onSubmit={(e) => void handleSubmit(e)} className="mt-5 space-y-4">
                {mode === "register" ? (
                  <div className="grid gap-4 sm:grid-cols-2">
                    <div>
                      <label
                        htmlFor="auth-full-name"
                        className="block text-xs font-medium text-slate-300"
                      >
                        Full Name
                      </label>
                      <input
                        id="auth-full-name"
                        type="text"
                        required
                        minLength={2}
                        maxLength={120}
                        value={fullName}
                        onChange={(e) => setFullName(e.target.value)}
                        placeholder="Alex Mercer"
                        className="mt-1.5 w-full rounded-xl border border-slate-800 bg-[#06080d] px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
                      />
                    </div>

                    <div>
                      <label
                        htmlFor="auth-account-type"
                        className="block text-xs font-medium text-slate-300"
                      >
                        Workspace Type
                      </label>
                      <select
                        id="auth-account-type"
                        value={accountType}
                        onChange={(e) => setAccountType(e.target.value as AccountType)}
                        className="mt-1.5 w-full rounded-xl border border-slate-800 bg-[#06080d] px-3.5 py-2.5 text-sm text-slate-100 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
                      >
                        <option value="individual">Individual</option>
                        <option value="business">Small Business (Team RBAC)</option>
                      </select>
                    </div>
                  </div>
                ) : null}

                <div>
                  <label htmlFor="auth-email" className="block text-xs font-medium text-slate-300">
                    Email Address
                  </label>
                  <input
                    id="auth-email"
                    type="email"
                    required
                    autoComplete="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="analyst@company.com"
                    className="mt-1.5 w-full rounded-xl border border-slate-800 bg-[#06080d] px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
                  />
                </div>

                {mode === "register" ? (
                  <div>
                    <label
                      htmlFor="auth-workspace-name"
                      className="block text-xs font-medium text-slate-300"
                    >
                      Workspace Name{" "}
                      <span className="font-normal text-slate-500">(optional)</span>
                    </label>
                    <input
                      id="auth-workspace-name"
                      type="text"
                      maxLength={120}
                      value={workspaceName}
                      onChange={(e) => setWorkspaceName(e.target.value)}
                      placeholder={
                        accountType === "business"
                          ? "Acme Security Operations"
                          : "Personal Threat Lab"
                      }
                      className="mt-1.5 w-full rounded-xl border border-slate-800 bg-[#06080d] px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
                    />
                  </div>
                ) : null}

                <div>
                  <label
                    htmlFor="auth-password"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Password
                  </label>
                  <div className="relative mt-1.5">
                    <input
                      id="auth-password"
                      type={showPassword ? "text" : "password"}
                      required
                      minLength={mode === "register" ? 10 : 1}
                      autoComplete={mode === "login" ? "current-password" : "new-password"}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Enter secure passphrase"
                      className="w-full rounded-xl border border-slate-800 bg-[#06080d] py-2.5 pr-10 pl-3.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      aria-label={showPassword ? "Hide password" : "Show password"}
                      className="absolute inset-y-0 right-2.5 flex items-center text-slate-400 hover:text-slate-200"
                    >
                      {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>

                  {mode === "register" ? (
                    <ul className="mt-2.5 grid gap-1.5 sm:grid-cols-3">
                      {[
                        { ok: hasMinLen, label: "10+ characters" },
                        { ok: hasUpperAndLower, label: "Upper & lowercase" },
                        { ok: hasNumberOrSymbol, label: "Number or symbol" },
                      ].map((rule) => (
                        <li
                          key={rule.label}
                          className={cn(
                            "flex items-center gap-1.5 text-[11px]",
                            rule.ok ? "text-emerald-300" : "text-slate-500",
                          )}
                        >
                          <CheckCircle2
                            className={cn(
                              "h-3.5 w-3.5 shrink-0",
                              rule.ok ? "text-emerald-400" : "text-slate-600",
                            )}
                          />
                          <span>{rule.label}</span>
                        </li>
                      ))}
                    </ul>
                  ) : null}
                </div>

                <button
                  type="submit"
                  disabled={submitting || backendReady === false}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-slate-950 shadow-[0_10px_25px_-10px_rgba(16,185,129,0.55)] transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-emerald-400/50"
                >
                  <KeyRound className="h-4 w-4" />
                  <span>
                    {submitting
                      ? mode === "login"
                        ? "Verifying credentials..."
                        : "Provisioning workspace..."
                      : mode === "login"
                        ? "Sign In"
                        : "Create Workspace & Sign In"}
                  </span>
                </button>
              </form>
            </Card>
          </div>
        </section>

        {/* Smooth Transition into Architecture & Capabilities Section */}
        <section id="capabilities-showcase" className="mt-16 space-y-6 border-t border-slate-800/70 pt-12">
          <ScrollReveal>
            <div className="flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
              <div>
                <Badge tone="blue">Defensive Investigation Suite</Badge>
                <h2 className="mt-2 font-[var(--font-display)] text-2xl font-semibold tracking-tight text-slate-50">
                  Built for Explainable Threat Triage
                </h2>
              </div>
              <p className="max-w-md text-xs text-slate-400">
                Every detection separates local ML/heuristic risk signals from confirmed external
                threat intelligence feeds.
              </p>
            </div>
          </ScrollReveal>

          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {CAPABILITY_CARDS.map((cap, idx) => {
              const Icon = cap.icon;
              return (
                <ScrollReveal key={cap.title} delay={idx * 0.06}>
                  <Card tilt glow={cap.tone === "emerald" ? "emerald" : "cyan"} className="h-full">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-slate-700/70 bg-[#070a10] text-emerald-400">
                        <Icon className="h-4 w-4" />
                      </div>
                      <Badge tone={cap.tone}>{cap.badge}</Badge>
                    </div>
                    <h3 className="mt-3 font-[var(--font-display)] text-sm font-semibold text-slate-100">
                      {cap.title}
                    </h3>
                    <p className="mt-1.5 text-xs leading-relaxed text-slate-400">{cap.summary}</p>
                  </Card>
                </ScrollReveal>
              );
            })}
          </div>

          <ScrollReveal delay={0.1}>
            <div className="grid gap-4 lg:grid-cols-2">
              <ExpandableCard
                title="Zero-Trust Access & Tenant Architecture"
                subtitle="Argon2id credentials, rotating refresh tokens, and 4-tier workspace RBAC"
                badge={<Badge tone="emerald">Verified</Badge>}
                defaultOpen
              >
                <ul className="space-y-2.5 text-xs text-slate-300">
                  <li className="flex items-start gap-2.5">
                    <Lock className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                    <span>
                      <strong className="text-slate-100">Argon2id + Rotating JWTs:</strong>{" "}
                      Short-lived access tokens paired with single-use refresh tokens and automatic
                      replay revocation.
                    </span>
                  </li>
                  <li className="flex items-start gap-2.5">
                    <Users className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />
                    <span>
                      <strong className="text-slate-100">4-Tier Workspace RBAC:</strong> Enforces{" "}
                      <code className="font-mono text-emerald-300">owner</code>,{" "}
                      <code className="font-mono text-sky-300">admin</code>,{" "}
                      <code className="font-mono text-slate-200">analyst</code>, and{" "}
                      <code className="font-mono text-slate-400">viewer</code> boundaries across all
                      endpoints.
                    </span>
                  </li>
                  <li className="flex items-start gap-2.5">
                    <Database className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                    <span>
                      <strong className="text-slate-100">12-Table Persistence & Audit Ledger:</strong>{" "}
                      PostgreSQL 16 / SQLite dev schema managed via versioned Alembic migrations (
                      {readiness?.database.driver ?? "SQLAlchemy Async"}).
                    </span>
                  </li>
                </ul>
              </ExpandableCard>

              <ExpandableCard
                title="Grounded AI Assistant & Executive Reporting"
                subtitle="Telemetry-cited guidance and sanitized ReportLab PDF briefs"
                badge={<Badge tone="blue">AI + PDF</Badge>}
                defaultOpen
              >
                <ul className="space-y-2.5 text-xs text-slate-300">
                  <li className="flex items-start gap-2.5">
                    <Bot className="mt-0.5 h-4 w-4 shrink-0 text-cyan-300" />
                    <span>
                      <strong className="text-slate-100">Context-Grounded Explanations:</strong>{" "}
                      Inspects persisted URL, file, email, login batch, and incident records with
                      server-side LLM support and deterministic offline reasoning.
                    </span>
                  </li>
                  <li className="flex items-start gap-2.5">
                    <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                    <span>
                      <strong className="text-slate-100">Audit-Logged PDF & CSV Exports:</strong>{" "}
                      Generates sanitized ReportLab PDFs per incident or workspace alongside
                      formula-safe IOC CSV exports.
                    </span>
                  </li>
                </ul>
              </ExpandableCard>
            </div>
          </ScrollReveal>
        </section>
      </main>
    </div>
  );
}
