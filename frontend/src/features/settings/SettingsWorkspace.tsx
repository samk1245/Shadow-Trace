import { motion, useReducedMotion } from "framer-motion";
import {
  CheckCircle2,
  ChevronDown,
  Download,
  FileText,
  KeyRound,
  Laptop,
  Lock,
  ScrollText,
  ShieldAlert,
  SlidersHorizontal,
  Trash2,
  UserPlus,
  Users,
} from "lucide-react";
import { Fragment, useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { TextReveal } from "../../components/ui/AnimatedText";
import { Badge } from "../../components/ui/Badge";
import { ConfirmDialog } from "../../components/ui/ConfirmDialog";
import { SkeletonTable } from "../../components/ui/MotionPrimitives";
import { StatusBanner } from "../../components/ui/StatusBanner";
import { ApiClientError, authApi, settingsApi } from "../../lib/api";
import { cn } from "../../lib/cn";
import { downloadBlobFile } from "../../lib/csv";
import { useTheme } from "../../lib/theme";
import type {
  AccountType,
  AuditLogItem,
  PaginationMeta,
  RoleName,
  SessionItem,
  UserPreferencesResponse,
  WorkspaceMemberItem,
  WorkspaceSettingsResponse,
} from "../../types/auth";

type SettingsTab = "workspace" | "members" | "sessions" | "audit";

interface SettingsWorkspaceProps {
  activeRole: RoleName;
  currentUserId: string;
  currentUserName?: string;
  currentUserEmail?: string;
  preferences?: UserPreferencesResponse | null;
  onPreferencesUpdated?: (prefs: UserPreferencesResponse) => void;
  onWorkspaceUpdated: () => Promise<void>;
  onSignedOutAll: () => void;
}

const ROLE_TONE: Record<RoleName, "emerald" | "cyan" | "orange" | "neutral"> = {
  owner: "emerald",
  admin: "cyan",
  analyst: "orange",
  viewer: "neutral",
};

export function SettingsWorkspace({
  activeRole,
  currentUserId,
  currentUserName = "",
  currentUserEmail = "",
  preferences,
  onPreferencesUpdated,
  onWorkspaceUpdated,
  onSignedOutAll,
}: SettingsWorkspaceProps) {
  const prefersReduced = useReducedMotion();
  const { theme, setTheme } = useTheme();
  const [activeTab, setActiveTab] = useState<SettingsTab>("workspace");

  const [profileName, setProfileName] = useState(currentUserName);
  const [jobTitle, setJobTitle] = useState(preferences?.job_title ?? "");
  const [timezone, setTimezone] = useState(preferences?.timezone ?? "UTC");
  const [defaultDays, setDefaultDays] = useState<7 | 14 | 30 | 90>(
    preferences?.default_dashboard_days ?? 14,
  );
  const [liveTelemetry, setLiveTelemetry] = useState(preferences?.live_telemetry_enabled ?? true);
  const [notifyMinSeverity, setNotifyMinSeverity] = useState<
    "info" | "warning" | "high" | "critical"
  >(preferences?.notify_min_severity ?? "info");
  const [compactTables, setCompactTables] = useState(preferences?.compact_tables ?? false);
  const [savingProfile, setSavingProfile] = useState(false);
  const [savingPrefs, setSavingPrefs] = useState(false);

  const [confirmState, setConfirmState] = useState<{
    title: string;
    description: string;
    confirmLabel: string;
    onConfirm: () => Promise<void>;
  } | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  useEffect(() => {
    setProfileName(currentUserName);
  }, [currentUserName]);

  useEffect(() => {
    if (preferences) {
      setJobTitle(preferences.job_title ?? "");
      setTimezone(preferences.timezone || "UTC");
      setDefaultDays(preferences.default_dashboard_days);
      setLiveTelemetry(preferences.live_telemetry_enabled);
      setNotifyMinSeverity(preferences.notify_min_severity);
      setCompactTables(preferences.compact_tables);
    }
  }, [preferences]);

  const [settingsData, setSettingsData] = useState<WorkspaceSettingsResponse | null>(null);
  const [members, setMembers] = useState<WorkspaceMemberItem[]>([]);
  const [sessions, setSessions] = useState<SessionItem[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [auditMeta, setAuditMeta] = useState<PaginationMeta | null>(null);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const [wsName, setWsName] = useState("");
  const [wsType, setWsType] = useState<AccountType>("individual");
  const [savingWs, setSavingWs] = useState(false);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [savingPw, setSavingPw] = useState(false);

  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<"admin" | "analyst" | "viewer">("analyst");
  const [addingMember, setAddingMember] = useState(false);

  const [auditPage, setAuditPage] = useState(1);
  const [auditActionFilter, setAuditActionFilter] = useState("");
  const [auditActorFilter, setAuditActorFilter] = useState("");
  const [auditResourceFilter, setAuditResourceFilter] = useState("");
  const [auditDateFrom, setAuditDateFrom] = useState("");
  const [auditDateTo, setAuditDateTo] = useState("");
  const [auditStatusFilter, setAuditStatusFilter] = useState<"" | "success" | "failure" | "denied">(
    "",
  );
  const [expandedAuditId, setExpandedAuditId] = useState<string | null>(null);
  const [loadingAudit, setLoadingAudit] = useState(false);
  const [exportingAudit, setExportingAudit] = useState(false);

  const isAdminOrOwner = activeRole === "owner" || activeRole === "admin";
  const isOwner = activeRole === "owner";
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const loadCoreSettings = useCallback(async () => {
    if (mountedRef.current) {
      setLoading(true);
      setError(null);
    }
    try {
      const [wsSettings, memberList, sessionList] = await Promise.all([
        settingsApi.getSettings(),
        settingsApi.getMembers(),
        authApi.getSessions(),
      ]);
      if (!mountedRef.current) {
        return;
      }
      setSettingsData(wsSettings);
      setWsName(wsSettings.workspace.name);
      setWsType(wsSettings.workspace.account_type);
      setMembers(memberList);
      setSessions(sessionList.sessions);
    } catch (err) {
      if (mountedRef.current) {
        setError(
          err instanceof ApiClientError ? err.message : "Failed to load workspace settings.",
        );
      }
    } finally {
      if (mountedRef.current) {
        setLoading(false);
      }
    }
  }, []);

  const loadAuditLogs = useCallback(async () => {
    if (!isAdminOrOwner) {
      return;
    }
    if (mountedRef.current) {
      setLoadingAudit(true);
    }
    try {
      const data = await settingsApi.getAuditLogs({
        page: auditPage,
        pageSize: 15,
        action: auditActionFilter,
        actor: auditActorFilter,
        resourceType: auditResourceFilter,
        dateFrom: auditDateFrom ? `${auditDateFrom}T00:00:00Z` : undefined,
        dateTo: auditDateTo ? `${auditDateTo}T23:59:59Z` : undefined,
        status: auditStatusFilter,
      });
      if (!mountedRef.current) {
        return;
      }
      setAuditLogs(data.items);
      setAuditMeta(data.pagination);
    } catch (err) {
      if (mountedRef.current) {
        setError(
          err instanceof ApiClientError ? err.message : "Failed to load workspace audit logs.",
        );
      }
    } finally {
      if (mountedRef.current) {
        setLoadingAudit(false);
      }
    }
  }, [
    auditActionFilter,
    auditActorFilter,
    auditDateFrom,
    auditDateTo,
    auditPage,
    auditResourceFilter,
    auditStatusFilter,
    isAdminOrOwner,
  ]);

  useEffect(() => {
    void loadCoreSettings();
  }, [loadCoreSettings]);

  useEffect(() => {
    if (activeTab === "audit" && isAdminOrOwner) {
      void loadAuditLogs();
    }
  }, [activeTab, isAdminOrOwner, loadAuditLogs]);

  async function handleSaveProfile(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setFeedback(null);
    const trimmed = profileName.trim();
    if (trimmed.length < 2) {
      setError("Display name must be at least 2 characters.");
      return;
    }
    setSavingProfile(true);
    try {
      await authApi.updateProfile({
        full_name: trimmed,
        job_title: jobTitle.trim() || null,
        timezone: timezone.trim() || "UTC",
      });
      const updatedPrefs = await authApi.getPreferences().catch(() => null);
      if (updatedPrefs) {
        onPreferencesUpdated?.(updatedPrefs);
      }
      await onWorkspaceUpdated();
      setFeedback("Operator profile updated.");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to update profile.");
    } finally {
      setSavingProfile(false);
    }
  }

  async function handleSavePreferences(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setFeedback(null);
    setSavingPrefs(true);
    try {
      const updated = await authApi.updatePreferences({
        theme,
        default_dashboard_days: defaultDays,
        live_telemetry_enabled: liveTelemetry,
        notify_min_severity: notifyMinSeverity,
        compact_tables: compactTables,
      });
      onPreferencesUpdated?.(updated);
      setFeedback("Personalized preferences saved.");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to save preferences.");
    } finally {
      setSavingPrefs(false);
    }
  }

  function handleThemeSelect(nextTheme: "dark" | "light") {
    setTheme(nextTheme);
    void authApi
      .updatePreferences({ theme: nextTheme })
      .then((updated) => onPreferencesUpdated?.(updated))
      .catch(() => {});
  }

  async function handleSaveWorkspace(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setFeedback(null);
    setSavingWs(true);
    try {
      await settingsApi.updateWorkspace({
        name: wsName.trim(),
        account_type: isOwner ? wsType : undefined,
      });
      await Promise.all([loadCoreSettings(), onWorkspaceUpdated()]);
      setFeedback("Workspace settings saved.");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to update workspace.");
    } finally {
      setSavingWs(false);
    }
  }

  async function handleChangePassword(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setFeedback(null);
    if (newPassword !== confirmPassword) {
      setError("New password and confirmation do not match.");
      return;
    }
    setSavingPw(true);
    try {
      const res = await authApi.changePassword({
        current_password: currentPassword,
        new_password: newPassword,
      });
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setFeedback(res.message);
      await loadCoreSettings();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to update password.");
    } finally {
      setSavingPw(false);
    }
  }

  async function handleAddMember(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setFeedback(null);
    setAddingMember(true);
    try {
      await settingsApi.addMember({
        email: inviteEmail.trim(),
        role: inviteRole,
      });
      setInviteEmail("");
      setFeedback("Member added to workspace.");
      await loadCoreSettings();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to add member.");
    } finally {
      setAddingMember(false);
    }
  }

  async function handleRoleChange(memberId: string, role: RoleName) {
    setError(null);
    setFeedback(null);
    try {
      await settingsApi.updateMemberRole(memberId, role);
      setFeedback("Member RBAC role updated.");
      await loadCoreSettings();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to update member role.");
    }
  }

  async function handleRemoveMember(memberId: string, email: string) {
    setError(null);
    setFeedback(null);
    try {
      const res = await settingsApi.removeMember(memberId);
      setFeedback(res.message || `Removed ${email}.`);
      await loadCoreSettings();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to remove member.");
    }
  }

  async function handleRevokeSession(sessionId: string, isCurrent: boolean) {
    setError(null);
    setFeedback(null);
    try {
      await authApi.revokeSession(sessionId);
      if (isCurrent) {
        onSignedOutAll();
        return;
      }
      setFeedback("Session revoked immediately.");
      await loadCoreSettings();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to revoke session.");
    }
  }

  async function handleLogoutAll(keepCurrent: boolean) {
    setError(null);
    setFeedback(null);
    try {
      const res = await authApi.logoutAll(keepCurrent);
      if (!keepCurrent) {
        onSignedOutAll();
        return;
      }
      setFeedback(res.message);
      await loadCoreSettings();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to revoke sessions.");
    }
  }

  return (
    <div className="space-y-8">
      {/* Masthead & Underline Tabs */}
      <section className="space-y-6 border-b border-slate-800/80">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div className="space-y-2">
            <div className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.18em] text-emerald-300">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
              <span>Tenant Governance · Role: {activeRole}</span>
            </div>
            <TextReveal
              as="h2"
              text="Workspace, RBAC & Session Security"
              accent="cyan-sheen"
              variant="slide-right"
              className="font-[var(--font-display)] text-2xl font-bold tracking-tight sm:text-3xl"
            />
            <p className="max-w-2xl text-xs leading-relaxed text-slate-400">
              Manage tenant metadata, team role assignments, active JWT sessions, integration
              status, and append-only security audit logs.
            </p>
          </div>
          <Badge tone={ROLE_TONE[activeRole]}>Role: {activeRole}</Badge>
        </div>

        <div className="flex flex-wrap gap-6 text-xs">
          {(
            [
              { id: "workspace", label: "Workspace & Security", icon: Lock },
              { id: "members", label: "Team & RBAC", icon: Users },
              { id: "sessions", label: "Sessions", icon: Laptop },
              { id: "audit", label: "Audit Logs", icon: ScrollText },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            const selected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => {
                  setActiveTab(tab.id);
                  setError(null);
                  setFeedback(null);
                }}
                className={cn(
                  "relative inline-flex items-center gap-1.5 pb-3 font-[var(--font-display)] text-[13px] font-semibold transition-colors",
                  selected ? "text-emerald-300" : "text-slate-400 hover:text-slate-200",
                )}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{tab.label}</span>
                {selected ? (
                  <motion.span
                    layoutId={prefersReduced ? undefined : "settings-tab-underline"}
                    transition={{ type: "spring", stiffness: 380, damping: 32 }}
                    className="absolute right-0 bottom-0 left-0 h-0.5 rounded-full bg-gradient-to-r from-emerald-400 to-cyan-400"
                  />
                ) : null}
              </button>
            );
          })}
        </div>
      </section>

      {error ? (
        <StatusBanner variant="error" title="Action Could Not Complete" description={error} />
      ) : null}

      {feedback ? (
        <StatusBanner variant="success" title="Updated" description={feedback} />
      ) : null}

      {loading && !settingsData ? (
        <StatusBanner
          variant="loading"
          title="Loading Workspace Controls"
          description="Fetching workspace settings, member roster, and active session status..."
        />
      ) : null}

      {activeTab === "workspace" && settingsData ? (
          <motion.div
            key="workspace"
            initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: -4 }}
            transition={{ duration: 0.18 }}
            className="grid gap-6 lg:grid-cols-2"
          >
            <div className="st-panel rounded-xl p-5 lg:col-span-2">
              <div className="flex flex-col gap-6 lg:flex-row lg:items-start lg:justify-between">
                <form
                  onSubmit={(e) => void handleSaveProfile(e)}
                  className="flex-1 space-y-4"
                >
                  <div>
                    <h3 className="font-[var(--font-display)] text-base font-semibold text-slate-100">
                      Operator Profile
                    </h3>
                    <p className="mt-1 text-xs text-slate-400">
                      {currentUserEmail ? (
                        <>
                          Signed in as{" "}
                          <code className="font-mono text-cyan-300">{currentUserEmail}</code>
                        </>
                      ) : (
                        "Update your operator profile details."
                      )}
                    </p>
                  </div>

                  <div className="grid gap-3 sm:grid-cols-3">
                    <div>
                      <label
                        htmlFor="profile-name-input"
                        className="block text-xs font-medium text-slate-300"
                      >
                        Display Name
                      </label>
                      <input
                        id="profile-name-input"
                        type="text"
                        required
                        minLength={2}
                        maxLength={120}
                        value={profileName}
                        onChange={(e) => setProfileName(e.target.value)}
                        className="mt-1.5 w-full rounded-lg border border-slate-800 bg-[#06090f] px-3 py-2 text-sm text-slate-100 focus:border-emerald-500/50 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="profile-title-input"
                        className="block text-xs font-medium text-slate-300"
                      >
                        Job Title / Role
                      </label>
                      <input
                        id="profile-title-input"
                        type="text"
                        maxLength={100}
                        value={jobTitle}
                        onChange={(e) => setJobTitle(e.target.value)}
                        placeholder="e.g. Security Analyst"
                        className="mt-1.5 w-full rounded-lg border border-slate-800 bg-[#06090f] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/50 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="profile-tz-select"
                        className="block text-xs font-medium text-slate-300"
                      >
                        Timezone
                      </label>
                      <select
                        id="profile-tz-select"
                        value={timezone}
                        onChange={(e) => setTimezone(e.target.value)}
                        className="mt-1.5 w-full rounded-lg border border-slate-800 bg-[#06090f] px-3 py-2 text-sm text-slate-100 focus:border-emerald-500/50 focus:outline-none"
                      >
                        <option value="UTC">UTC</option>
                        <option value="America/New_York">America/New_York (ET)</option>
                        <option value="America/Los_Angeles">America/Los_Angeles (PT)</option>
                        <option value="Europe/London">Europe/London (GMT/BST)</option>
                        <option value="Europe/Berlin">Europe/Berlin (CET)</option>
                        <option value="Asia/Kolkata">Asia/Kolkata (IST)</option>
                        <option value="Asia/Tokyo">Asia/Tokyo (JST)</option>
                      </select>
                    </div>
                  </div>

                  <button
                    type="submit"
                    disabled={savingProfile}
                    className="inline-flex shrink-0 items-center justify-center rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    {savingProfile ? "Saving..." : "Save Profile"}
                  </button>
                </form>

                <div className="border-t border-slate-800 pt-4 lg:w-64 lg:border-t-0 lg:border-l lg:pt-0 lg:pl-5">
                  <h4 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                    Appearance
                  </h4>
                  <p className="mt-1 text-xs text-slate-400">
                    Choose your persisted interface theme.
                  </p>
                  <div
                    role="group"
                    aria-label="Theme preference"
                    className="mt-3 grid grid-cols-2 gap-1.5 rounded-lg border border-slate-800 bg-[#06090f] p-1"
                  >
                    <button
                      type="button"
                      onClick={() => handleThemeSelect("dark")}
                      aria-pressed={theme === "dark"}
                      className={cn(
                        "rounded-md px-3 py-1.5 text-xs font-medium transition",
                        theme === "dark"
                          ? "bg-emerald-500/20 text-emerald-300"
                          : "text-slate-400 hover:text-slate-100",
                      )}
                    >
                      Dark
                    </button>
                    <button
                      type="button"
                      onClick={() => handleThemeSelect("light")}
                      aria-pressed={theme === "light"}
                      className={cn(
                        "rounded-md px-3 py-1.5 text-xs font-medium transition",
                        theme === "light"
                          ? "bg-emerald-500/20 text-emerald-300"
                          : "text-slate-400 hover:text-slate-100",
                      )}
                    >
                      Light
                    </button>
                  </div>
                </div>
              </div>
            </div>

            <div className="st-panel rounded-xl p-5 lg:col-span-2">
              <div className="flex items-center gap-2">
                <SlidersHorizontal className="h-4 w-4 text-emerald-400" />
                <h3 className="font-[var(--font-display)] text-base font-semibold text-slate-100">
                  Personalized Telemetry & Alert Preferences
                </h3>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Customize default dashboard windows, live SSE updates, and minimum notification severity.
              </p>

              <form onSubmit={(e) => void handleSavePreferences(e)} className="mt-4 space-y-4">
                <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                  <div>
                    <label htmlFor="pref-days" className="block text-xs font-medium text-slate-300">
                      Default Analytics Window
                    </label>
                    <select
                      id="pref-days"
                      value={defaultDays}
                      onChange={(e) => setDefaultDays(Number(e.target.value) as 7 | 14 | 30 | 90)}
                      className="mt-1.5 w-full rounded-lg border border-slate-800 bg-[#06090f] px-3 py-2 text-xs text-slate-100"
                    >
                      <option value={7}>Last 7 Days</option>
                      <option value={14}>Last 14 Days</option>
                      <option value={30}>Last 30 Days</option>
                      <option value={90}>Last 90 Days</option>
                    </select>
                  </div>

                  <div>
                    <label
                      htmlFor="pref-notify-sev"
                      className="block text-xs font-medium text-slate-300"
                    >
                      Min Notification Severity
                    </label>
                    <select
                      id="pref-notify-sev"
                      value={notifyMinSeverity}
                      onChange={(e) =>
                        setNotifyMinSeverity(
                          e.target.value as "info" | "warning" | "high" | "critical",
                        )
                      }
                      className="mt-1.5 w-full rounded-lg border border-slate-800 bg-[#06090f] px-3 py-2 text-xs text-slate-100"
                    >
                      <option value="info">All Alerts (Info+)</option>
                      <option value="warning">Warning & Above</option>
                      <option value="high">High & Critical</option>
                      <option value="critical">Critical Only</option>
                    </select>
                  </div>

                  <label className="flex cursor-pointer items-center justify-between rounded-lg border border-slate-800 bg-[#06090f] px-3 py-2.5 text-xs text-slate-200">
                    <span>Real-time Telemetry Sync</span>
                    <input
                      type="checkbox"
                      checked={liveTelemetry}
                      onChange={(e) => setLiveTelemetry(e.target.checked)}
                    />
                  </label>

                  <label className="flex cursor-pointer items-center justify-between rounded-lg border border-slate-800 bg-[#06090f] px-3 py-2.5 text-xs text-slate-200">
                    <span>Compact Data Tables</span>
                    <input
                      type="checkbox"
                      checked={compactTables}
                      onChange={(e) => setCompactTables(e.target.checked)}
                    />
                  </label>
                </div>

                <button
                  type="submit"
                  disabled={savingPrefs}
                  className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-bold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
                >
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  <span>{savingPrefs ? "Saving Preferences..." : "Save Preferences"}</span>
                </button>
              </form>
            </div>

            <div className="st-panel rounded-xl p-5">
              <h3 className="font-[var(--font-display)] text-base font-semibold text-slate-100">
                Tenant Workspace Configuration
              </h3>
              <p className="mt-1 text-xs text-slate-400">
                Slug: <code className="font-mono text-cyan-300">{settingsData.workspace.slug}</code>{" "}
                · {settingsData.member_count} member(s)
              </p>

              <form onSubmit={(e) => void handleSaveWorkspace(e)} className="mt-5 space-y-4">
                <div>
                  <label
                    htmlFor="ws-name-input"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Workspace Name
                  </label>
                  <input
                    id="ws-name-input"
                    type="text"
                    required
                    minLength={2}
                    maxLength={120}
                    disabled={!isAdminOrOwner}
                    value={wsName}
                    onChange={(e) => setWsName(e.target.value)}
                    className="mt-1.5 w-full rounded-lg border border-slate-800 bg-[#06090f] px-3.5 py-2 text-sm text-slate-100 disabled:opacity-60"
                  />
                </div>

                <div>
                  <label
                    htmlFor="ws-type-select"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Account Type{" "}
                    {!isOwner ? (
                      <span className="font-normal text-slate-500">(Owner only)</span>
                    ) : null}
                  </label>
                  <select
                    id="ws-type-select"
                    disabled={!isOwner}
                    value={wsType}
                    onChange={(e) => setWsType(e.target.value as AccountType)}
                    className="mt-1.5 w-full rounded-lg border border-slate-800 bg-[#06090f] px-3.5 py-2 text-sm text-slate-100 disabled:opacity-60"
                  >
                    <option value="individual">Individual</option>
                    <option value="business">Small Business</option>
                  </select>
                </div>

                {isAdminOrOwner ? (
                  <button
                    type="submit"
                    disabled={savingWs}
                    className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-bold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    <span>{savingWs ? "Saving..." : "Save Workspace"}</span>
                  </button>
                ) : (
                  <p className="text-xs text-slate-400">
                    Read-only view. Workspace modifications require{" "}
                    <code className="font-mono text-cyan-300">admin</code> or{" "}
                    <code className="font-mono text-emerald-300">owner</code> privileges.
                  </p>
                )}
              </form>
            </div>

            <div className="space-y-6">
              <div className="st-panel rounded-xl p-5">
                <h3 className="font-[var(--font-display)] text-base font-semibold text-slate-100">
                  Server Integration Status
                </h3>
                <p className="mt-1 text-xs text-slate-400">
                  API keys remain strictly server-side; only readiness status is exposed.
                </p>

                <div className="mt-4 divide-y divide-slate-800/70">
                  {[
                    {
                      label: "VirusTotal API",
                      configured: settingsData.integrations.virustotal_configured,
                    },
                    {
                      label: "URLhaus Feed",
                      configured: settingsData.integrations.urlhaus_configured,
                    },
                    {
                      label: "LLM Assistant",
                      configured: settingsData.integrations.llm_configured,
                    },
                    {
                      label: "Redis Cache",
                      configured: settingsData.integrations.redis_configured,
                    },
                  ].map((item) => (
                    <div
                      key={item.label}
                      className="flex items-center justify-between py-2.5 first:pt-0 last:pb-0"
                    >
                      <span className="text-xs font-medium text-slate-200">{item.label}</span>
                      <Badge tone={item.configured ? "emerald" : "neutral"}>
                        {item.configured ? "Configured" : "Fallback"}
                      </Badge>
                    </div>
                  ))}
                </div>
              </div>

              <div className="st-panel rounded-xl p-5">
                <div className="flex items-center gap-2">
                  <KeyRound className="h-4 w-4 text-cyan-400" />
                  <h3 className="font-[var(--font-display)] text-base font-semibold text-slate-100">
                    Update Account Password
                  </h3>
                </div>
                <p className="mt-1 text-xs text-slate-400">
                  Rotating your password automatically revokes all other active sessions.
                </p>

                <form onSubmit={(e) => void handleChangePassword(e)} className="mt-4 space-y-3">
                  <div>
                    <label htmlFor="pw-current" className="block text-xs text-slate-300">
                      Current Password
                    </label>
                    <input
                      id="pw-current"
                      type="password"
                      required
                      value={currentPassword}
                      onChange={(e) => setCurrentPassword(e.target.value)}
                      className="mt-1 w-full rounded-lg border border-slate-800 bg-[#06090f] px-3 py-2 text-sm text-slate-100"
                    />
                  </div>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div>
                      <label htmlFor="pw-new" className="block text-xs text-slate-300">
                        New Password
                      </label>
                      <input
                        id="pw-new"
                        type="password"
                        required
                        minLength={10}
                        value={newPassword}
                        onChange={(e) => setNewPassword(e.target.value)}
                        className="mt-1 w-full rounded-lg border border-slate-800 bg-[#06090f] px-3 py-2 text-sm text-slate-100"
                      />
                    </div>
                    <div>
                      <label htmlFor="pw-confirm" className="block text-xs text-slate-300">
                        Confirm New Password
                      </label>
                      <input
                        id="pw-confirm"
                        type="password"
                        required
                        minLength={10}
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                        className="mt-1 w-full rounded-lg border border-slate-800 bg-[#06090f] px-3 py-2 text-sm text-slate-100"
                      />
                    </div>
                  </div>
                  <button
                    type="submit"
                    disabled={savingPw}
                    className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-4 py-2 text-xs font-semibold text-cyan-300 transition hover:bg-cyan-500/20 disabled:opacity-50"
                  >
                    {savingPw ? "Updating..." : "Update Password"}
                  </button>
                </form>
              </div>
            </div>
          </motion.div>
        ) : null}

        {activeTab === "members" ? (
          <motion.div
            key="members"
            initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: -4 }}
            transition={{ duration: 0.18 }}
            className="space-y-6"
          >
            {isAdminOrOwner ? (
              <div className="st-panel rounded-xl p-5">
                <div className="flex items-center gap-2">
                  <UserPlus className="h-4 w-4 text-emerald-400" />
                  <h3 className="font-[var(--font-display)] text-base font-semibold text-slate-100">
                    Add Registered User to Workspace
                  </h3>
                </div>
                <form
                  onSubmit={(e) => void handleAddMember(e)}
                  className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-end"
                >
                  <div className="flex-1">
                    <label htmlFor="invite-email" className="block text-xs text-slate-300">
                      Registered User Email
                    </label>
                    <input
                      id="invite-email"
                      type="email"
                      required
                      value={inviteEmail}
                      onChange={(e) => setInviteEmail(e.target.value)}
                      placeholder="teammate@company.com"
                      className="mt-1 w-full rounded-lg border border-slate-800 bg-[#06090f] px-3.5 py-2 text-sm text-slate-100"
                    />
                  </div>
                  <div className="sm:w-44">
                    <label htmlFor="invite-role" className="block text-xs text-slate-300">
                      Role
                    </label>
                    <select
                      id="invite-role"
                      value={inviteRole}
                      onChange={(e) =>
                        setInviteRole(e.target.value as "admin" | "analyst" | "viewer")
                      }
                      className="mt-1 w-full rounded-lg border border-slate-800 bg-[#06090f] px-3 py-2 text-sm text-slate-100"
                    >
                      <option value="analyst">Analyst</option>
                      <option value="viewer">Viewer</option>
                      {isOwner ? <option value="admin">Admin</option> : null}
                    </select>
                  </div>
                  <button
                    type="submit"
                    disabled={addingMember}
                    className="inline-flex items-center justify-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-bold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
                  >
                    {addingMember ? "Adding..." : "Add Member"}
                  </button>
                </form>
              </div>
            ) : null}

            <div className="st-panel rounded-xl p-5">
              <h3 className="font-[var(--font-display)] text-base font-semibold text-slate-100">
                Workspace Roster ({members.length})
              </h3>
              <div className="mt-4 divide-y divide-slate-800/70">
                {members.map((member) => {
                  const isSelf = member.user_id === currentUserId;
                  const canModifyTarget =
                    isOwner ||
                    (isAdminOrOwner && member.role !== "owner" && member.role !== "admin");
                  return (
                    <div
                      key={member.id}
                      className="flex flex-col gap-3 py-3 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between"
                    >
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="text-sm font-medium text-slate-100">
                            {member.full_name}
                          </span>
                          <Badge tone={ROLE_TONE[member.role]}>{member.role}</Badge>
                          {isSelf ? <Badge tone="neutral">You</Badge> : null}
                        </div>
                        <p className="mt-0.5 font-mono text-xs text-slate-400">{member.email}</p>
                      </div>

                      <div className="flex items-center gap-2">
                        {canModifyTarget ? (
                          <>
                            <select
                              aria-label={`Change role for ${member.email}`}
                              value={member.role}
                              onChange={(e) =>
                                void handleRoleChange(member.id, e.target.value as RoleName)
                              }
                              className="rounded-md border border-slate-800 bg-[#06090f] px-2.5 py-1.5 text-xs text-slate-200"
                            >
                              {isOwner ? <option value="owner">owner</option> : null}
                              {isOwner ? <option value="admin">admin</option> : null}
                              <option value="analyst">analyst</option>
                              <option value="viewer">viewer</option>
                            </select>
                            <button
                              type="button"
                              onClick={() =>
                                setConfirmState({
                                  title: "Remove Workspace Member",
                                  description: `Remove ${member.email} (${member.role}) from this workspace? They will immediately lose access to tenant records.`,
                                  confirmLabel: "Remove Member",
                                  onConfirm: () => handleRemoveMember(member.id, member.email),
                                })
                              }
                              aria-label={`Remove ${member.email}`}
                              className="rounded-md border border-slate-800 bg-[#06090f] p-1.5 text-slate-400 transition hover:border-rose-500/40 hover:text-rose-300"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </>
                        ) : (
                          <span className="font-mono text-[11px] text-slate-500">
                            Joined {new Date(member.joined_at).toLocaleDateString()}
                          </span>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {settingsData ? (
              <div className="st-panel rounded-xl p-5">
                <h3 className="font-[var(--font-display)] text-base font-semibold text-slate-100">
                  RBAC Permission Matrix
                </h3>
                <div className="mt-4 grid gap-4 md:grid-cols-2">
                  {settingsData.rbac_roles.map((roleInfo) => (
                    <div
                      key={roleInfo.role}
                      className="rounded-lg border border-slate-800/80 border-l-2 border-l-emerald-400/60 bg-[#06090f] p-4"
                    >
                      <div className="flex items-center justify-between">
                        <Badge tone={ROLE_TONE[roleInfo.role]}>{roleInfo.role}</Badge>
                        <span className="font-mono text-[11px] text-slate-500">
                          Level {roleInfo.level}
                        </span>
                      </div>
                      <p className="mt-2 text-xs text-slate-400">{roleInfo.summary}</p>
                      <ul className="mt-2.5 space-y-1 text-[11px] text-slate-300">
                        {roleInfo.permissions.map((perm) => (
                          <li key={perm} className="flex items-start gap-1.5">
                            <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-emerald-400" />
                            <span>{perm}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}
          </motion.div>
        ) : null}

        {activeTab === "sessions" ? (
          <motion.div
            key="sessions"
            initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: -4 }}
            transition={{ duration: 0.18 }}
            className="st-panel rounded-xl p-5"
          >
            <div className="flex flex-col gap-3 border-b border-slate-800/80 pb-4 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <h3 className="font-[var(--font-display)] text-base font-semibold text-slate-100">
                  Active & Recent Sessions
                </h3>
                <p className="mt-1 text-xs text-slate-400">
                  Revoking a session immediately invalidates both its refresh and access JWTs.
                </p>
              </div>

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() =>
                    setConfirmState({
                      title: "Revoke Other Sessions",
                      description:
                        "Immediately invalidate every other active session for your account while keeping this browser signed in?",
                      confirmLabel: "Revoke Others",
                      onConfirm: () => handleLogoutAll(true),
                    })
                  }
                  className="rounded-lg border border-slate-700 bg-[#06090f] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-orange-400/50 hover:text-orange-300"
                >
                  Revoke Other Sessions
                </button>
                <button
                  type="button"
                  onClick={() =>
                    setConfirmState({
                      title: "Sign Out All Devices",
                      description:
                        "Revoke all active JWT refresh sessions including your current device? You will need to sign in again.",
                      confirmLabel: "Sign Out All",
                      onConfirm: () => handleLogoutAll(false),
                    })
                  }
                  className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300 transition hover:bg-rose-500/20"
                >
                  Sign Out All Devices
                </button>
              </div>
            </div>

            <div className="mt-4 divide-y divide-slate-800/70">
              {sessions.map((sess) => (
                <div
                  key={sess.id}
                  className="flex flex-col gap-2 py-3 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium text-slate-100">
                        {sess.device_label ?? "Web Session"}
                      </span>
                      {sess.is_current ? <Badge tone="cyan">Current</Badge> : null}
                      <Badge tone={sess.is_active ? "emerald" : "neutral"}>
                        {sess.is_active ? "Active" : "Revoked / Expired"}
                      </Badge>
                    </div>
                    <p className="mt-1 font-mono text-[11px] text-slate-400">
                      IP: {sess.ip_address ?? "unknown"} · Created{" "}
                      {new Date(sess.created_at).toLocaleString()} · Expires{" "}
                      {new Date(sess.expires_at).toLocaleDateString()}
                    </p>
                  </div>

                  {sess.is_active ? (
                    <button
                      type="button"
                      onClick={() => void handleRevokeSession(sess.id, sess.is_current)}
                      className="inline-flex shrink-0 items-center gap-1.5 self-start rounded-md border border-slate-800 bg-[#06090f] px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-rose-500/40 hover:text-rose-300 sm:self-center"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      <span>{sess.is_current ? "Sign Out" : "Revoke"}</span>
                    </button>
                  ) : null}
                </div>
              ))}
            </div>
          </motion.div>
        ) : null}

        {activeTab === "audit" ? (
          !isAdminOrOwner ? (
            <motion.div
              key="audit-restricted"
              initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              className="st-panel rounded-xl border-l-2 border-l-orange-400 p-5"
            >
              <div className="flex items-start gap-3">
                <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-orange-400" />
                <div>
                  <h3 className="font-[var(--font-display)] text-base font-semibold text-slate-100">
                    Owner or Admin Role Required
                  </h3>
                  <p className="mt-1 text-xs leading-relaxed text-slate-400">
                    Workspace-wide append-only security audit logs are restricted by RBAC to{" "}
                    <code className="font-mono text-emerald-300">owner</code> and{" "}
                    <code className="font-mono text-cyan-300">admin</code> roles. Your current role
                    is <code className="font-mono text-slate-200">{activeRole}</code>.
                  </p>
                </div>
              </div>
            </motion.div>
          ) : (
            <motion.div
              key="audit"
              initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              className="st-panel rounded-xl p-5"
            >
              <div className="flex flex-col gap-3 border-b border-slate-800/80 pb-4 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <h3 className="font-[var(--font-display)] text-base font-semibold text-slate-100">
                    Security Audit Ledger
                  </h3>
                  <p className="mt-0.5 text-xs text-slate-400">
                    Immutable event trail scoped strictly to this workspace.
                  </p>
                </div>

                <div className="flex flex-wrap gap-2">
                  <input
                    type="text"
                    value={auditActionFilter}
                    onChange={(e) => {
                      setAuditActionFilter(e.target.value);
                      setAuditPage(1);
                    }}
                    placeholder="Filter action (e.g. auth)"
                    aria-label="Filter audit action"
                    className="w-36 rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500"
                  />
                  <input
                    type="text"
                    value={auditActorFilter}
                    onChange={(e) => {
                      setAuditActorFilter(e.target.value);
                      setAuditPage(1);
                    }}
                    placeholder="Filter actor email"
                    aria-label="Filter audit actor"
                    className="w-36 rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500"
                  />
                  <input
                    type="text"
                    value={auditResourceFilter}
                    onChange={(e) => {
                      setAuditResourceFilter(e.target.value);
                      setAuditPage(1);
                    }}
                    placeholder="Resource type"
                    aria-label="Filter audit resource"
                    className="w-32 rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500"
                  />
                  <select
                    aria-label="Filter audit status"
                    value={auditStatusFilter}
                    onChange={(e) => {
                      setAuditStatusFilter(
                        e.target.value as "" | "success" | "failure" | "denied",
                      );
                      setAuditPage(1);
                    }}
                    className="rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 text-xs text-slate-200"
                  >
                    <option value="">All Statuses</option>
                    <option value="success">Success</option>
                    <option value="failure">Failure</option>
                    <option value="denied">Denied</option>
                  </select>
                  <input
                    type="date"
                    aria-label="Audit logs start date"
                    value={auditDateFrom}
                    onChange={(e) => {
                      setAuditDateFrom(e.target.value);
                      setAuditPage(1);
                    }}
                    className="rounded-lg border border-slate-800 bg-[#06090f] px-2 py-1.5 font-mono text-[11px] text-slate-200"
                  />
                  <input
                    type="date"
                    aria-label="Audit logs end date"
                    value={auditDateTo}
                    onChange={(e) => {
                      setAuditDateTo(e.target.value);
                      setAuditPage(1);
                    }}
                    className="rounded-lg border border-slate-800 bg-[#06090f] px-2 py-1.5 font-mono text-[11px] text-slate-200"
                  />
                  <button
                    type="button"
                    disabled={exportingAudit}
                    onClick={async () => {
                      setExportingAudit(true);
                      try {
                        const blob = await settingsApi.exportAuditLogs("csv", {
                          action: auditActionFilter || undefined,
                          actor: auditActorFilter || undefined,
                          resourceType: auditResourceFilter || undefined,
                          dateFrom: auditDateFrom ? `${auditDateFrom}T00:00:00Z` : undefined,
                          dateTo: auditDateTo ? `${auditDateTo}T23:59:59Z` : undefined,
                          status: auditStatusFilter || undefined,
                        });
                        downloadBlobFile(blob, "shadowtrace-audit-logs.csv");
                      } catch (err) {
                        setError(
                          err instanceof ApiClientError
                            ? err.message
                            : "Failed to export audit logs.",
                        );
                      } finally {
                        setExportingAudit(false);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-emerald-500/40 hover:text-emerald-300 disabled:opacity-50"
                  >
                    <Download className="h-3.5 w-3.5 text-emerald-400" />
                    <span>CSV</span>
                  </button>
                  <button
                    type="button"
                    disabled={exportingAudit}
                    onClick={async () => {
                      setExportingAudit(true);
                      try {
                        const blob = await settingsApi.exportAuditLogs("pdf", {
                          action: auditActionFilter || undefined,
                          actor: auditActorFilter || undefined,
                          resourceType: auditResourceFilter || undefined,
                          dateFrom: auditDateFrom ? `${auditDateFrom}T00:00:00Z` : undefined,
                          dateTo: auditDateTo ? `${auditDateTo}T23:59:59Z` : undefined,
                          status: auditStatusFilter || undefined,
                        });
                        downloadBlobFile(blob, "shadowtrace-audit-logs.pdf");
                      } catch (err) {
                        setError(
                          err instanceof ApiClientError
                            ? err.message
                            : "Failed to export audit logs.",
                        );
                      } finally {
                        setExportingAudit(false);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-orange-400/40 hover:text-orange-300 disabled:opacity-50"
                  >
                    <FileText className="h-3.5 w-3.5 text-orange-400" />
                    <span>PDF</span>
                  </button>
                  <button
                    type="button"
                    disabled={exportingAudit}
                    onClick={async () => {
                      setExportingAudit(true);
                      try {
                        const blob = await settingsApi.exportAuditLogs("json", {
                          action: auditActionFilter || undefined,
                          actor: auditActorFilter || undefined,
                          resourceType: auditResourceFilter || undefined,
                          dateFrom: auditDateFrom ? `${auditDateFrom}T00:00:00Z` : undefined,
                          dateTo: auditDateTo ? `${auditDateTo}T23:59:59Z` : undefined,
                          status: auditStatusFilter || undefined,
                        });
                        downloadBlobFile(blob, "shadowtrace-audit-logs.json");
                      } catch (err) {
                        setError(
                          err instanceof ApiClientError
                            ? err.message
                            : "Failed to export audit logs.",
                        );
                      } finally {
                        setExportingAudit(false);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-[#06090f] px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/40 hover:text-cyan-300 disabled:opacity-50"
                  >
                    <Download className="h-3.5 w-3.5 text-cyan-400" />
                    <span>JSON</span>
                  </button>
                </div>
              </div>

              {loadingAudit ? (
                <SkeletonTable rows={5} />
              ) : auditLogs.length === 0 ? (
                <p className="py-6 text-xs text-slate-400">
                  No audit events matched the selected filter.
                </p>
              ) : (
                <div className="st-table-scroll mt-4">
                  <table className="w-full text-left text-xs">
                    <thead className="st-sticky-thead">
                      <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-500">
                        <th className="py-2 pr-3">Timestamp</th>
                        <th className="py-2 pr-3">Action</th>
                        <th className="py-2 pr-3">Actor</th>
                        <th className="py-2 pr-3">Resource</th>
                        <th className="py-2 pr-3">IP</th>
                        <th className="py-2 pr-3">Status</th>
                        <th className="py-2 text-right">Details</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {auditLogs.map((log) => {
                        const isExpanded = expandedAuditId === log.id;
                        return (
                          <Fragment key={log.id}>
                            <tr className="text-slate-300 hover:bg-slate-900/35">
                              <td className="py-2.5 pr-3 font-mono text-[11px] whitespace-nowrap text-slate-400">
                                {new Date(log.created_at).toLocaleString()}
                              </td>
                              <td className="py-2.5 pr-3 font-mono text-[11px] text-cyan-300">
                                {log.action}
                              </td>
                              <td className="py-2.5 pr-3 text-slate-300">
                                {log.actor_email ?? "anonymous"}
                              </td>
                              <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400">
                                {log.resource_type}
                              </td>
                              <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400">
                                {log.ip_address ?? "—"}
                              </td>
                              <td className="py-2.5 pr-3">
                                <Badge
                                  tone={
                                    log.status === "success"
                                      ? "emerald"
                                      : log.status === "denied"
                                        ? "red"
                                        : "orange"
                                  }
                                >
                                  {log.status}
                                </Badge>
                              </td>
                              <td className="py-2.5 text-right">
                                <button
                                  type="button"
                                  aria-expanded={isExpanded}
                                  onClick={() =>
                                    setExpandedAuditId((prev) => (prev === log.id ? null : log.id))
                                  }
                                  className="inline-flex items-center gap-1 rounded border border-slate-800 bg-[#06090f] px-2 py-0.5 text-[10px] text-slate-300 hover:border-cyan-400/40"
                                >
                                  <span>JSON</span>
                                  <ChevronDown
                                    className={cn(
                                      "h-3 w-3 transition-transform",
                                      isExpanded && "rotate-180",
                                    )}
                                  />
                                </button>
                              </td>
                            </tr>
                            {isExpanded ? (
                              <tr className="bg-[#06090f]/80">
                                <td colSpan={7} className="px-3 py-2.5">
                                  <pre className="overflow-x-auto font-mono text-[11px] text-slate-300">
                                    {JSON.stringify(
                                      {
                                        resource_id: log.resource_id,
                                        user_agent: log.user_agent,
                                        details: log.details,
                                      },
                                      null,
                                      2,
                                    )}
                                  </pre>
                                </td>
                              </tr>
                            ) : null}
                          </Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}

              {auditMeta && auditMeta.total_pages > 1 ? (
                <div className="mt-4 flex items-center justify-between border-t border-slate-800/80 pt-3 text-xs text-slate-400">
                  <span>
                    Page {auditMeta.page} of {auditMeta.total_pages} ({auditMeta.total_items} events)
                  </span>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      disabled={auditPage <= 1}
                      onClick={() => setAuditPage((p) => Math.max(1, p - 1))}
                      className="rounded-md border border-slate-800 px-3 py-1 text-slate-200 disabled:opacity-40"
                    >
                      Previous
                    </button>
                    <button
                      type="button"
                      disabled={auditPage >= auditMeta.total_pages}
                      onClick={() => setAuditPage((p) => p + 1)}
                      className="rounded-md border border-slate-800 px-3 py-1 text-slate-200 disabled:opacity-40"
                    >
                      Next
                    </button>
                  </div>
                </div>
              ) : null}
            </motion.div>
          )
        ) : null}

      <ConfirmDialog
        open={confirmState !== null}
        onClose={() => setConfirmState(null)}
        onConfirm={async () => {
          if (!confirmState) {
            return;
          }
          setConfirmBusy(true);
          try {
            await confirmState.onConfirm();
          } finally {
            setConfirmBusy(false);
            setConfirmState(null);
          }
        }}
        title={confirmState?.title ?? "Confirm Action"}
        description={confirmState?.description ?? ""}
        confirmLabel={confirmState?.confirmLabel ?? "Confirm"}
        destructive
        busy={confirmBusy}
      />
    </div>
  );
}
