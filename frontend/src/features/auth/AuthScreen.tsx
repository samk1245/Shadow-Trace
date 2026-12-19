import { motion, useReducedMotion, useScroll, useTransform } from "framer-motion";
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
  Users,
} from "lucide-react";
import { Suspense, lazy, useEffect, useState, type FormEvent } from "react";
import { Footer } from "../../components/layout/Footer";
import { AmbientBackdrop } from "../../components/ui/AmbientBackdrop";
import {
  KineticTicker,
  ScrollReveal,
  SlidingPhrases,
  TextReveal,
} from "../../components/ui/AnimatedText";
import { Badge } from "../../components/ui/Badge";
import { Card, ExpandableCard } from "../../components/ui/Card";
import { StatusBanner } from "../../components/ui/StatusBanner";
import { ThemeToggle } from "../../components/ui/ThemeToggle";
import { ApiClientError, authApi } from "../../lib/api";
import { cn } from "../../lib/cn";
import type { AccountType, AuthResponse } from "../../types/auth";
import type { HealthResponse, ReadinessResponse } from "../../types/system";

const HeroScene3D = lazy(() => import("./HeroScene3D"));

interface AuthScreenProps {
  health: HealthResponse | null;
  readiness: ReadinessResponse | null;
  systemError: string | null;
  isCheckingSystem: boolean;
  sessionNotice: string | null;
  onRetrySystem: () => void;
  onAuthenticated: (auth: AuthResponse) => void;
}

const CAPABILITY_DOSSIERS = [
  {
    index: "01",
    icon: Globe,
    title: "SSRF-Guarded URL Intelligence",
    badge: "XGBoost + RDAP",
    tone: "emerald" as const,
    accent: "emerald" as const,
    summary:
      "Inspects lexical phishing signals, Punycode homographs, RDAP domain age, and multi-hop redirects while blocking private/loopback/metadata targets.",
    details: [
      "Blocks RFC-1918, loopback, link-local (169.254.169.254), and obfuscated integer IP SSRF bypasses.",
      "Combines 20-feature XGBoost inference with independent VirusTotal & URLhaus provenance.",
      "Single inspection or parallel batch scan (up to 20 URLs per burst).",
    ],
  },
  {
    index: "02",
    icon: FileSearch,
    title: "Zero-Execution Static Quarantine",
    badge: "Magic Bytes + Entropy",
    tone: "cyan" as const,
    accent: "cyan" as const,
    summary:
      "Hashes uploads in memory (SHA-256/MD5) and exposes double extensions, bidi overrides, Office macros, and script payloads without executing binaries.",
    details: [
      "Validates magic-byte signatures against declared extensions to expose spoofed executables.",
      "Computes Shannon entropy and inspects ZIP archives & OOXML macro structures safely.",
      "Bounded 10 MB memory stream with zero disk execution.",
    ],
  },
  {
    index: "03",
    icon: Activity,
    title: "Behavioral Login Analytics",
    badge: "Isolation Forest",
    tone: "orange" as const,
    accent: "orange" as const,
    summary:
      "Scores exported authentication CSV batches for brute-force bursts, off-hours anomalies, credential stuffing, and impossible travel patterns.",
    details: [
      "Extracts sliding-window failure bursts, velocity spikes, and geo-distance jumps via Pandas.",
      "Scores events with scikit-learn Isolation Forest and human-readable anomaly drivers.",
      "Formula-neutralized CSV exports for clean SOC escalation.",
    ],
  },
  {
    index: "04",
    icon: Radar,
    title: "Cross-Module Threat Graph",
    badge: "3D & 2D Topology",
    tone: "lime" as const,
    accent: "lime" as const,
    summary:
      "Automatically correlates URLs, emails, hashes, and login IPs into triaged incidents, grounded AI briefs, and sanitized ReportLab PDFs.",
    details: [
      "Interactive Three.js WebGL 3D orbit graph paired with click-to-pivot 2D SVG topology.",
      "Automatic cross-module correlation engine linking IOCs to live workspace incidents.",
      "Audit-logged ReportLab PDF executive posture & incident briefs.",
    ],
  },
];

const TICKER_ITEMS: Array<{ label: string; tone: "emerald" | "lime" | "cyan" | "orange" }> = [
  { label: "SSRF Redirect Guard", tone: "emerald" },
  { label: "Zero-Execution Quarantine", tone: "cyan" },
  { label: "XGBoost URL Scoring", tone: "lime" },
  { label: "Isolation Forest Auth ML", tone: "orange" },
  { label: "RFC-5322 & EML Forensics", tone: "cyan" },
  { label: "3D Threat Relationship Graph", tone: "emerald" },
  { label: "ReportLab Sanitized PDFs", tone: "lime" },
];

interface AuthFormPanelProps {
  backendReady: boolean | null;
  onAuthenticated: (auth: AuthResponse) => void;
}

function AuthFormPanel({ backendReady, onAuthenticated }: AuthFormPanelProps) {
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
    <Card elevated accentTop="emerald" glow="emerald">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
        <div>
          <h1 className="font-[var(--font-display)] text-xl font-bold tracking-tight text-slate-50 sm:text-2xl">
            {mode === "login" ? "Sign in to ShadowTrace" : "Create Security Workspace"}
          </h1>
          <p className="mt-1 text-xs text-slate-400">
            {mode === "login"
              ? "Authenticate to enter your tenant investigation console."
              : "Provision an Argon2id-protected account and workspace."}
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Authentication mode"
          className="inline-flex rounded-lg border border-slate-800 bg-[#05070b] p-0.5"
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
              "rounded-md px-3 py-1.5 text-xs font-medium transition",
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
              "rounded-md px-3 py-1.5 text-xs font-medium transition",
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
          <StatusBanner variant="error" title="Authentication Error" description={formError} />
        </div>
      ) : null}

      <form onSubmit={(e) => void handleSubmit(e)} className="mt-5 space-y-4">
        {mode === "register" ? (
          <div className="grid gap-3.5 sm:grid-cols-2">
            <div>
              <label htmlFor="auth-full-name" className="block text-xs font-medium text-slate-300">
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
                className="mt-1.5 w-full rounded-lg border border-slate-800 bg-[#05070b] px-3 py-2.5 text-sm text-slate-100 placeholder:text-slate-600 focus:border-emerald-400/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/15"
              />
            </div>

            <div>
              <label htmlFor="auth-account-type" className="block text-xs font-medium text-slate-300">
                Workspace Type
              </label>
              <select
                id="auth-account-type"
                value={accountType}
                onChange={(e) => setAccountType(e.target.value as AccountType)}
                className="mt-1.5 w-full rounded-lg border border-slate-800 bg-[#05070b] px-3 py-2.5 text-sm text-slate-100 focus:border-emerald-400/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/15"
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
            className="mt-1.5 w-full rounded-lg border border-slate-800 bg-[#05070b] px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-600 focus:border-emerald-400/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/15"
          />
        </div>

        {mode === "register" ? (
          <div>
            <label
              htmlFor="auth-workspace-name"
              className="block text-xs font-medium text-slate-300"
            >
              Workspace Name <span className="font-normal text-slate-500">(optional)</span>
            </label>
            <input
              id="auth-workspace-name"
              type="text"
              maxLength={120}
              value={workspaceName}
              onChange={(e) => setWorkspaceName(e.target.value)}
              placeholder={
                accountType === "business" ? "Acme Security Operations" : "Personal Threat Lab"
              }
              className="mt-1.5 w-full rounded-lg border border-slate-800 bg-[#05070b] px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-600 focus:border-emerald-400/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/15"
            />
          </div>
        ) : null}

        <div>
          <label htmlFor="auth-password" className="block text-xs font-medium text-slate-300">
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
              className="w-full rounded-lg border border-slate-800 bg-[#05070b] py-2.5 pr-10 pl-3.5 text-sm text-slate-100 placeholder:text-slate-600 focus:border-emerald-400/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/15"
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
          className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-slate-950 shadow-[0_10px_28px_-10px_rgba(16,185,129,0.6)] transition hover:bg-emerald-400 active:scale-[0.99] disabled:cursor-not-allowed disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-emerald-400/50"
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
  );
}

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
  const { scrollY } = useScroll();
  const heroShift = useTransform(scrollY, [0, 500], [0, prefersReduced ? 0 : -24]);
  const [webglReady, setWebglReady] = useState(false);

  useEffect(() => {
    if (prefersReduced || typeof document === "undefined") {
      return;
    }
    try {
      const probe = document.createElement("canvas");
      if (probe.getContext("webgl2") || probe.getContext("webgl")) {
        setWebglReady(true);
      }
    } catch {
      setWebglReady(false);
    }
  }, [prefersReduced]);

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

  return (
    <div className="relative min-h-screen bg-[var(--st-bg)] text-[var(--st-text-primary)]">
      <AmbientBackdrop intensity="hero" />

      <header className="st-glass-overlay sticky top-0 z-30 border-x-0 border-t-0 border-b border-slate-800/80">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-500/35 bg-emerald-500/10 text-emerald-400">
              <Shield className="h-4 w-4" />
            </div>
            <div className="flex items-baseline gap-2.5">
              <span className="font-[var(--font-display)] text-base font-bold tracking-tight text-slate-50">
                Shadow<span className="text-emerald-400">Trace</span>
              </span>
              <span className="hidden font-mono text-[10px] uppercase tracking-[0.2em] text-cyan-300/80 sm:inline">
                Cyber Threat Intelligence
              </span>
            </div>
          </div>

          <nav className="hidden items-center gap-1 md:flex" aria-label="Landing navigation">
            <a
              href="#capabilities-showcase"
              onClick={(e) => {
                e.preventDefault();
                scrollToElement("capabilities-showcase");
              }}
              className="rounded-lg px-3 py-1.5 text-xs font-medium text-slate-400 transition hover:text-emerald-300"
            >
              Capabilities
            </a>
            <a
              href="#architecture-trust"
              onClick={(e) => {
                e.preventDefault();
                scrollToElement("architecture-trust");
              }}
              className="rounded-lg px-3 py-1.5 text-xs font-medium text-slate-400 transition hover:text-cyan-300"
            >
              Architecture
            </a>
          </nav>

          <div className="flex items-center gap-2">
            <div className="inline-flex items-center gap-2 rounded-lg border border-slate-800 bg-[#080c13] px-2.5 py-1.5 text-xs">
              <span
                className={cn(
                  "h-2 w-2 rounded-full",
                  backendReady === true && "bg-emerald-400 shadow-[0_0_8px_#34d399]",
                  backendReady === false && "bg-rose-400",
                  backendReady === null && "animate-pulse bg-cyan-400",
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

            <ThemeToggle compact />

            <button
              type="button"
              onClick={onRetrySystem}
              disabled={isCheckingSystem}
              aria-label="Refresh API status"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-[#0c111a] px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-emerald-500/40 hover:text-emerald-300 disabled:opacity-60"
            >
              <RefreshCw
                className={cn("h-3.5 w-3.5", isCheckingSystem && "animate-spin text-emerald-400")}
              />
              <span className="hidden sm:inline">Probe</span>
            </button>
          </div>
        </div>
      </header>

      <main className="relative z-10">
        {/* Cinematic Hero Band */}
        <section className="relative overflow-hidden border-b border-slate-800/70">
          {webglReady && !prefersReduced ? (
            <Suspense fallback={null}>
              <HeroScene3D />
            </Suspense>
          ) : null}

          <div className="relative z-10 mx-auto max-w-7xl px-4 pt-10 pb-12 sm:px-6 lg:px-8 lg:pt-16 lg:pb-16">
            {systemError ? (
              <div className="mb-8">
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
              <div className="mb-8">
                <StatusBanner variant="empty" title="Session Notice" description={sessionNotice} />
              </div>
            ) : null}

            <div className="grid gap-10 lg:grid-cols-12 lg:items-center lg:gap-12">
              {/* Left: Editorial Hero Typography & Telemetry Strip */}
              <motion.div style={{ y: heroShift }} className="min-w-0 space-y-7 lg:col-span-7">
                <motion.div
                  initial={prefersReduced ? false : { opacity: 0, x: -14 }}
                  animate={{ opacity: 1, x: 0 }}
                  transition={{ duration: 0.4, ease: [0.22, 1, 0.36, 1] }}
                  className="inline-flex items-center gap-2.5 font-mono text-[11px] uppercase tracking-[0.18em] text-slate-400"
                >
                  <span className="h-2 w-2 rounded-full bg-emerald-400 shadow-[0_0_10px_#34d399]" />
                  <span>
                    {health
                      ? `SHADOWTRACE v${health.version} · ${health.environment.toUpperCase()}`
                      : "DEFENSIVE CYBER-INTELLIGENCE PLATFORM"}
                  </span>
                </motion.div>

                <div className="space-y-4">
                  <h2 className="font-[var(--font-display)] text-4xl leading-[1.04] font-extrabold tracking-tight text-slate-50 sm:text-5xl lg:text-[56px]">
                    <TextReveal
                      as="span"
                      text="Autonomous Threat"
                      variant="word-slide"
                      staggerMs={55}
                      className="block"
                    />
                    <TextReveal
                      as="span"
                      text="Intelligence,"
                      variant="word-slide"
                      accent="emerald-lime"
                      staggerMs={70}
                      className="block"
                    />
                    <span className="block">
                      <TextReveal
                        as="span"
                        text="Grounded in"
                        variant="word-slide"
                        staggerMs={65}
                        className="text-slate-100"
                      />{" "}
                      <TextReveal
                        as="span"
                        text="Evidence."
                        variant="word-slide"
                        accent="ember"
                        staggerMs={80}
                      />
                    </span>
                  </h2>

                  <div className="flex items-center gap-2.5 font-mono text-xs text-cyan-300 sm:text-sm">
                    <span className="text-emerald-400">&gt;</span>
                    <SlidingPhrases
                      phrases={[
                        "SSRF-Guarded URL & Redirect Telemetry",
                        "Zero-Execution File Hash & Entropy Quarantine",
                        "Isolation Forest Login Anomaly Scoring",
                        "Cross-Module 3D IOC Graph & ReportLab PDFs",
                      ]}
                    />
                  </div>

                  <p className="max-w-xl text-sm leading-relaxed text-slate-400 sm:text-[15px]">
                    Inspect suspicious URLs, binaries, emails, and authentication logs in one
                    workspace-isolated security platform with strict provenance separation.
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-3.5">
                  <button
                    type="button"
                    onClick={() => scrollToElement("auth-console", true)}
                    className="group inline-flex items-center gap-2.5 rounded-lg bg-gradient-to-r from-emerald-400 via-lime-400 to-cyan-400 px-5 py-3 text-xs font-bold tracking-wide text-slate-950 shadow-[0_14px_34px_-12px_rgba(16,185,129,0.65)] transition hover:brightness-105 active:scale-[0.98]"
                  >
                    <span>Launch Console</span>
                    <ArrowRight className="h-4 w-4 transition-transform duration-200 group-hover:translate-x-1" />
                  </button>

                  <button
                    type="button"
                    onClick={() => scrollToElement("capabilities-showcase")}
                    className="inline-flex items-center gap-2 rounded-lg border border-slate-700/80 bg-[#080d14]/90 px-4 py-3 text-xs font-medium text-slate-200 transition hover:border-cyan-400/50 hover:text-cyan-200"
                  >
                    <span>Explore Architecture</span>
                    <ArrowDown className="h-3.5 w-3.5" />
                  </button>
                </div>

                {/* Architectural Telemetry Hairline Strip (replaces generic floating boxes) */}
                <div className="grid grid-cols-3 divide-x divide-slate-800/90 border-t border-slate-800/80 pt-5">
                  <div className="pr-4">
                    <p className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                      Identity Layer
                    </p>
                    <p className="mt-1 font-mono text-xs font-semibold text-emerald-300">
                      Argon2id + JWT
                    </p>
                  </div>
                  <div className="px-4">
                    <p className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                      Database Probe
                    </p>
                    <p className="mt-1 truncate font-mono text-xs font-semibold text-cyan-300">
                      {readiness?.database.status ?? "Probing"}
                    </p>
                  </div>
                  <div className="pl-4">
                    <p className="font-mono text-[10px] uppercase tracking-wider text-slate-500">
                      Access Control
                    </p>
                    <p className="mt-1 font-mono text-xs font-semibold text-orange-300">
                      4-Tier RBAC
                    </p>
                  </div>
                </div>
              </motion.div>

              {/* Right: Zero-Trust Authentication Console */}
              <motion.div
                id="auth-console"
                initial={prefersReduced ? false : { opacity: 0, y: 18, scale: 0.985 }}
                animate={{ opacity: 1, y: 0, scale: 1 }}
                transition={{ duration: 0.5, delay: 0.08, ease: [0.22, 1, 0.36, 1] }}
                className="min-w-0 lg:col-span-5"
              >
                <AuthFormPanel backendReady={backendReady} onAuthenticated={onAuthenticated} />
              </motion.div>
            </div>
          </div>

          {/* Smooth Kinetic Ticker Transition */}
          <div className="border-t border-slate-800/60 bg-[#06090f]/85 px-4 py-1.5 sm:px-6 lg:px-8">
            <div className="mx-auto max-w-7xl">
              <KineticTicker items={TICKER_ITEMS} />
            </div>
          </div>
        </section>

        {/* Asymmetrical Capabilities Dossier Showcase */}
        <section
          id="capabilities-showcase"
          className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:px-8"
        >
          <div className="grid gap-10 lg:grid-cols-12 lg:items-start">
            <ScrollReveal direction="left" className="space-y-4 lg:sticky lg:top-24 lg:col-span-5">
              <span className="font-mono text-[11px] uppercase tracking-[0.2em] text-cyan-300">
                Defensive Investigation Suite
              </span>
              <h2 className="font-[var(--font-display)] text-3xl leading-tight font-bold tracking-tight text-slate-50 sm:text-4xl">
                Built for{" "}
                <span className="st-gradient-emerald-lime">Explainable</span> Threat Triage.
              </h2>
              <p className="max-w-md text-sm leading-relaxed text-slate-400">
                Every pipeline separates local ML and heuristic risk signals from verified
                external threat intelligence feeds—no black-box verdicts.
              </p>
              <div className="border-l-2 border-emerald-500/60 pl-4 font-mono text-xs text-slate-300">
                Click any module dossier to inspect static safeguards, ML pipelines, and correlation
                boundaries.
              </div>
            </ScrollReveal>

            <div className="space-y-3 lg:col-span-7">
              {CAPABILITY_DOSSIERS.map((cap, idx) => {
                const Icon = cap.icon;
                return (
                  <ScrollReveal key={cap.title} delay={idx * 0.05} direction="right">
                    <ExpandableCard
                      defaultOpen={idx === 0}
                      accent={cap.accent}
                      title={
                        <span className="inline-flex items-center gap-2.5">
                          <span className="font-mono text-xs text-slate-500">{cap.index}</span>
                          <Icon className="h-4 w-4 text-emerald-400" />
                          <span>{cap.title}</span>
                        </span>
                      }
                      badge={<Badge tone={cap.tone}>{cap.badge}</Badge>}
                      subtitle={cap.summary}
                    >
                      <ul className="space-y-2 text-xs text-slate-300">
                        {cap.details.map((line) => (
                          <li key={line} className="flex items-start gap-2.5">
                            <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400" />
                            <span>{line}</span>
                          </li>
                        ))}
                      </ul>
                    </ExpandableCard>
                  </ScrollReveal>
                );
              })}
            </div>
          </div>
        </section>

        {/* Editorial Architecture & Governance Split */}
        <section
          id="architecture-trust"
          className="border-t border-slate-800/75 bg-[#06090e]/75 py-16"
        >
          <div className="mx-auto grid max-w-7xl gap-10 px-4 sm:px-6 lg:grid-cols-2 lg:px-8">
            <ScrollReveal direction="up">
              <div className="space-y-5 border-l-2 border-emerald-500/60 pl-6">
                <div className="flex items-center gap-2">
                  <Badge tone="emerald">Zero-Trust Identity</Badge>
                  <span className="font-mono text-[11px] text-slate-500">
                    {readiness?.database.driver ?? "SQLAlchemy Async"}
                  </span>
                </div>
                <h3 className="font-[var(--font-display)] text-2xl font-bold tracking-tight text-slate-50">
                  Tenant Isolation & Audit Ledger
                </h3>
                <ul className="space-y-3.5 text-xs leading-relaxed text-slate-300">
                  <li className="flex items-start gap-2.5">
                    <Lock className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                    <span>
                      <strong className="text-slate-100">Argon2id + Rotating JWTs:</strong>{" "}
                      Short-lived access tokens paired with single-use refresh tokens and automatic
                      replay revocation.
                    </span>
                  </li>
                  <li className="flex items-start gap-2.5">
                    <Users className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
                    <span>
                      <strong className="text-slate-100">4-Tier Workspace RBAC:</strong> Enforces{" "}
                      <code className="font-mono text-emerald-300">owner</code>,{" "}
                      <code className="font-mono text-cyan-300">admin</code>,{" "}
                      <code className="font-mono text-orange-300">analyst</code>, and{" "}
                      <code className="font-mono text-slate-400">viewer</code> boundaries across
                      every endpoint.
                    </span>
                  </li>
                  <li className="flex items-start gap-2.5">
                    <Database className="mt-0.5 h-4 w-4 shrink-0 text-lime-400" />
                    <span>
                      <strong className="text-slate-100">Append-Only Audit Trail:</strong>{" "}
                      PostgreSQL 16 / SQLite schema managed via versioned Alembic migrations.
                    </span>
                  </li>
                </ul>
              </div>
            </ScrollReveal>

            <ScrollReveal direction="up" delay={0.08}>
              <div className="space-y-5 border-l-2 border-orange-400/60 pl-6">
                <div className="flex items-center gap-2">
                  <Badge tone="orange">AI + ReportLab</Badge>
                  <span className="font-mono text-[11px] text-slate-500">
                    Telemetry-Cited Remediation
                  </span>
                </div>
                <h3 className="font-[var(--font-display)] text-2xl font-bold tracking-tight text-slate-50">
                  Grounded AI Assistant & Executive PDFs
                </h3>
                <ul className="space-y-3.5 text-xs leading-relaxed text-slate-300">
                  <li className="flex items-start gap-2.5">
                    <Bot className="mt-0.5 h-4 w-4 shrink-0 text-cyan-300" />
                    <span>
                      <strong className="text-slate-100">Context-Grounded Explanations:</strong>{" "}
                      Inspects persisted URL, file, email, login batch, and incident records with
                      server-side LLM support and deterministic offline reasoning.
                    </span>
                  </li>
                  <li className="flex items-start gap-2.5">
                    <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-orange-300" />
                    <span>
                      <strong className="text-slate-100">Sanitized PDF & CSV Exports:</strong>{" "}
                      Generates ReportLab PDF briefs per incident or workspace posture alongside
                      formula-safe IOC CSV exports.
                    </span>
                  </li>
                </ul>
              </div>
            </ScrollReveal>
          </div>
        </section>
      </main>

      <Footer version={health?.version ?? "0.1.0"} />
    </div>
  );
}
