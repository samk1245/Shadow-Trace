import { motion, useReducedMotion } from "framer-motion";
import {
  CheckCircle2,
  Download,
  KeyRound,
  Laptop,
  Lock,
  ScrollText,
  ShieldAlert,
  Trash2,
  UserPlus,
  Users,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { TextReveal } from "../../components/ui/AnimatedText";
import { Badge } from "../../components/ui/Badge";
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
  WorkspaceMemberItem,
  WorkspaceSettingsResponse,
} from "../../types/auth";

type SettingsTab = "workspace" | "members" | "sessions" | "audit";

interface SettingsWorkspaceProps {
  activeRole: RoleName;
  currentUserId: string;
  currentUserName?: string;
  currentUserEmail?: string;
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
  onWorkspaceUpdated,
  onSignedOutAll,
}: SettingsWorkspaceProps) {
  const prefersReduced = useReducedMotion();
  const { theme, setTheme } = useTheme();
  const [activeTab, setActiveTab] = useState<SettingsTab>("workspace");

  const [profileName, setProfileName] = useState(currentUserName);
  const [savingProfile, setSavingProfile] = useState(false);

  useEffect(() => {
    setProfileName(currentUserName);
  }, [currentUserName]);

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
  const [auditStatusFilter, setAuditStatusFilter] = useState<"" | "success" | "failure" | "denied">(
    "",
  );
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
  }, [auditActionFilter, auditPage, auditStatusFilter, isAdminOrOwner]);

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
      await authApi.updateProfile({ full_name: trimmed });
      await onWorkspaceUpdated();
      setFeedback("Profile updated.");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to update profile.");
    } finally {
      setSavingProfile(false);
    }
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
              <div className="flex flex-col gap-5 lg:flex-row lg:items-start lg:justify-between">
                <form
                  onSubmit={(e) => void handleSaveProfile(e)}
                  className="flex-1 space-y-3"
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
                        "Update your operator display name."
                      )}
                    </p>
                  </div>

                  <div className="flex flex-col gap-2.5 sm:flex-row sm:items-end">
                    <div className="flex-1">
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
                        className="mt-1.5 w-full rounded-lg border border-slate-800 bg-[#06090f] px-3.5 py-2 text-sm text-slate-100 focus:border-emerald-500/50 focus:outline-none"
                      />
                    </div>
                    <button
                      type="submit"
                      disabled={savingProfile || profileName.trim() === currentUserName.trim()}
                      className="inline-flex shrink-0 items-center justify-center rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      {savingProfile ? "Saving..." : "Save Profile"}
                    </button>
                  </div>
                </form>

                <div className="border-t border-slate-800 pt-4 lg:w-64 lg:border-t-0 lg:border-l lg:pt-0 lg:pl-5">
                  <h4 className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                    Appearance
                  </h4>
                  <p className="mt-1 text-xs text-slate-400">
                    Choose your interface theme.
                  </p>
                  <div
                    role="group"
                    aria-label="Theme preference"
                    className="mt-3 grid grid-cols-2 gap-1.5 rounded-lg border border-slate-800 bg-[#06090f] p-1"
                  >
                    <button
                      type="button"
                      onClick={() => setTheme("dark")}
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
                      onClick={() => setTheme("light")}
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
                              onClick={() => void handleRemoveMember(member.id, member.email)}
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
                  onClick={() => void handleLogoutAll(true)}
                  className="rounded-lg border border-slate-700 bg-[#06090f] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-orange-400/50 hover:text-orange-300"
                >
                  Revoke Other Sessions
                </button>
                <button
                  type="button"
                  onClick={() => void handleLogoutAll(false)}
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
                    className="rounded-lg border border-slate-800 bg-[#06090f] px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500"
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
                    className="rounded-lg border border-slate-800 bg-[#06090f] px-3 py-1.5 text-xs text-slate-200"
                  >
                    <option value="">All Statuses</option>
                    <option value="success">Success</option>
                    <option value="failure">Failure</option>
                    <option value="denied">Denied</option>
                  </select>
                  <button
                    type="button"
                    disabled={exportingAudit}
                    onClick={async () => {
                      setExportingAudit(true);
                      try {
                        const blob = await settingsApi.exportAuditLogs("csv", {
                          action: auditActionFilter || undefined,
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
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-[#06090f] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-emerald-500/40 hover:text-emerald-300 disabled:opacity-50"
                  >
                    <Download className="h-3.5 w-3.5 text-emerald-400" />
                    <span>Export CSV</span>
                  </button>
                  <button
                    type="button"
                    disabled={exportingAudit}
                    onClick={async () => {
                      setExportingAudit(true);
                      try {
                        const blob = await settingsApi.exportAuditLogs("json", {
                          action: auditActionFilter || undefined,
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
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-[#06090f] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/40 hover:text-cyan-300 disabled:opacity-50"
                  >
                    <Download className="h-3.5 w-3.5 text-cyan-400" />
                    <span>Export JSON</span>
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
                        <th className="py-2">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {auditLogs.map((log) => (
                        <tr key={log.id} className="text-slate-300">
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
                          <td className="py-2.5">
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
                        </tr>
                      ))}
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
    </div>
  );
}
