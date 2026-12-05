import {
  CheckCircle2,
  Database,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  RefreshCw,
  Shield,
  Users,
} from "lucide-react";
import { useState, type FormEvent } from "react";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";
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

export function AuthScreen({
  health,
  readiness,
  systemError,
  isCheckingSystem,
  sessionNotice,
  onRetrySystem,
  onAuthenticated,
}: AuthScreenProps) {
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
    <div className="min-h-screen bg-[#080a0e] text-slate-100">
      <header className="border-b border-slate-800/80 bg-[#0a0c10]/90 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-4 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
              <Shield className="h-4.5 w-4.5" />
            </div>
            <div>
              <span className="font-[var(--font-display)] text-base font-semibold tracking-tight text-slate-100">
                ShadowTrace
              </span>
              <span className="ml-2 font-mono text-[11px] uppercase tracking-widest text-emerald-400">
                Phase 2 · Auth & RBAC
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <div className="inline-flex items-center gap-2 rounded-full border border-slate-800 bg-[#06070a] px-3 py-1.5 text-xs">
              <span
                className={cn(
                  "h-2 w-2 rounded-full",
                  backendReady === true && "bg-emerald-400",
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
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-800 bg-[#11151d] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-emerald-500/40 hover:text-emerald-300 disabled:opacity-60"
            >
              <RefreshCw
                className={cn("h-3.5 w-3.5", isCheckingSystem && "animate-spin text-emerald-400")}
              />
              <span className="hidden sm:inline">Probe</span>
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-4 py-10 sm:px-6 lg:py-14">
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

        <div className="grid gap-8 lg:grid-cols-12 lg:items-start">
          {/* Authentication Form */}
          <Card elevated className="lg:col-span-7">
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
                className="inline-flex rounded-xl border border-slate-800 bg-[#06070a] p-1"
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
                      className="mt-1.5 w-full rounded-xl border border-slate-800 bg-[#06070a] px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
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
                      className="mt-1.5 w-full rounded-xl border border-slate-800 bg-[#06070a] px-3.5 py-2.5 text-sm text-slate-100 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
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
                  className="mt-1.5 w-full rounded-xl border border-slate-800 bg-[#06070a] px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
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
                    className="mt-1.5 w-full rounded-xl border border-slate-800 bg-[#06070a] px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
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
                    className="w-full rounded-xl border border-slate-800 bg-[#06070a] py-2.5 pr-10 pl-3.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/60 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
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
                className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50 focus:outline-none focus:ring-2 focus:ring-emerald-400/50"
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

          {/* Phase 2 Security Architecture Summary */}
          <div className="space-y-4 lg:col-span-5">
            <Card>
              <div className="flex items-center justify-between">
                <Badge tone="emerald">Phase 2 Active</Badge>
                <span className="font-mono text-[11px] text-slate-400">
                  {health ? `v${health.version} · ${health.environment}` : "Awaiting API"}
                </span>
              </div>
              <h2 className="mt-3 font-[var(--font-display)] text-lg font-semibold text-slate-100">
                Zero-Trust Access Foundation
              </h2>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                Every analysis, IOC, incident, and audit record in ShadowTrace is scoped to an
                authenticated tenant workspace with verified role permissions.
              </p>

              <ul className="mt-4 space-y-3 text-xs text-slate-300">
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
                    <code className="font-mono text-slate-400">viewer</code> boundaries on every
                    endpoint.
                  </span>
                </li>
                <li className="flex items-start gap-2.5">
                  <Database className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  <span>
                    <strong className="text-slate-100">12-Table Persistence & Audit Ledger:</strong>{" "}
                    PostgreSQL 16 / SQLite dev schema managed via versioned Alembic migrations.
                  </span>
                </li>
              </ul>
            </Card>

            <Card>
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-400">Database Probe</span>
                <Badge
                  tone={
                    readiness?.database.status === "healthy"
                      ? "emerald"
                      : readiness?.database.status === "unhealthy"
                        ? "red"
                        : "neutral"
                  }
                >
                  {readiness?.database.status ?? "Checking"}
                </Badge>
              </div>
              <p className="mt-2 font-mono text-[11px] text-slate-400">
                Driver: {readiness?.database.driver ?? "SQLAlchemy Async"}
              </p>
            </Card>
          </div>
        </div>
      </main>
    </div>
  );
}
