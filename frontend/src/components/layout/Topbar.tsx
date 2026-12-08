import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { Bell, BookmarkCheck, CheckCheck, LogOut, Menu, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { notificationsApi } from "../../lib/api";
import { cn } from "../../lib/cn";
import { useEvidenceVault } from "../../lib/investigationStore";
import type { RoleName, WorkspaceMembershipSummary, WorkspaceSummary } from "../../types/auth";
import type { NotificationItem } from "../../types/intelligence";
import type { NavSectionDefinition } from "../../types/navigation";
import { Badge } from "../ui/Badge";
import { Tooltip } from "../ui/MotionPrimitives";

interface TopbarProps {
  currentSection: NavSectionDefinition;
  backendHealthy: boolean | null;
  isLoading: boolean;
  onRefresh: () => void;
  onOpenMobileMenu: () => void;
  onOpenVault: () => void;
  activeWorkspace: WorkspaceSummary;
  activeRole: RoleName;
  workspaces: WorkspaceMembershipSummary[];
  onSwitchWorkspace: (workspaceId: string) => void;
  onSignOut: () => void;
}

export function Topbar({
  currentSection,
  backendHealthy,
  isLoading,
  onRefresh,
  onOpenMobileMenu,
  onOpenVault,
  activeWorkspace,
  activeRole,
  workspaces,
  onSwitchWorkspace,
  onSignOut,
}: TopbarProps) {
  const prefersReduced = useReducedMotion();
  const [notifOpen, setNotifOpen] = useState(false);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const { items: vaultItems } = useEvidenceVault(activeWorkspace.id);

  const loadNotifications = useCallback(async () => {
    try {
      const res = await notificationsApi.list(false);
      setNotifications(res.items ?? []);
      setUnreadCount(res.unread_count ?? 0);
    } catch {
      // Ignore transient offline errors on bell indicator
    }
  }, []);

  useEffect(() => {
    void loadNotifications();
  }, [loadNotifications, activeWorkspace.id]);

  async function handleMarkRead(id: string) {
    try {
      await notificationsApi.markRead(id);
      await loadNotifications();
    } catch {
      // Ignore
    }
  }

  async function handleMarkAllRead() {
    try {
      await notificationsApi.markAllRead();
      await loadNotifications();
    } catch {
      // Ignore
    }
  }

  return (
    <header className="sticky top-0 z-30 flex h-16 items-center justify-between gap-3 border-b border-slate-800/75 bg-[#070a10]/82 px-4 backdrop-blur-xl sm:px-6">
      <div className="flex min-w-0 items-center gap-3">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="inline-flex rounded-xl border border-slate-800 bg-slate-900/80 p-2 text-slate-300 transition hover:border-emerald-500/40 hover:text-white lg:hidden"
        >
          <Menu className="h-4 w-4" />
        </button>

        <div className="flex min-w-0 items-center gap-2.5">
          <h1 className="truncate font-[var(--font-display)] text-base font-bold tracking-tight text-slate-100 sm:text-lg">
            {currentSection.label}
          </h1>
          <Badge tone="emerald" className="hidden sm:inline-flex">
            Active · Phase {Math.max(2, currentSection.targetPhase)}
          </Badge>
        </div>
      </div>

      <div className="relative flex items-center gap-2">
        {workspaces.length > 0 ? (
          <div className="hidden items-center gap-1.5 rounded-xl border border-slate-800 bg-[#05070b] px-2.5 py-1 md:flex">
            <select
              aria-label="Active workspace"
              value={activeWorkspace.id}
              onChange={(e) => onSwitchWorkspace(e.target.value)}
              className="max-w-[160px] bg-transparent text-xs font-medium text-slate-200 focus:outline-none"
            >
              {workspaces.map((item) => (
                <option
                  key={item.workspace.id}
                  value={item.workspace.id}
                  className="bg-[#0a0c10] text-slate-100"
                >
                  {item.workspace.name} ({item.role})
                </option>
              ))}
            </select>
            <Badge tone="neutral" className="px-2 py-0 text-[10px]">
              {activeRole}
            </Badge>
          </div>
        ) : null}

        {/* Evidence Management Vault */}
        <Tooltip content="Open Evidence Vault & Case Notes">
          <button
            type="button"
            onClick={onOpenVault}
            aria-label="Evidence Vault"
            className="relative inline-flex items-center gap-1.5 rounded-xl border border-slate-800 bg-[#101622] px-2.5 py-2 text-xs font-medium text-slate-200 transition hover:border-cyan-400/40 hover:text-cyan-200"
          >
            <BookmarkCheck className="h-4 w-4 text-cyan-300" />
            <span className="hidden sm:inline">Vault</span>
            {vaultItems.length > 0 ? (
              <span className="flex h-4 min-w-4 items-center justify-center rounded-full bg-cyan-500/20 px-1 font-mono text-[10px] font-semibold text-cyan-200">
                {vaultItems.length}
              </span>
            ) : null}
          </button>
        </Tooltip>

        {/* Notification Center Bell */}
        <div className="relative">
          <button
            type="button"
            aria-label="Notifications"
            onClick={() => {
              const next = !notifOpen;
              setNotifOpen(next);
              if (next) {
                void loadNotifications();
              }
            }}
            className="relative inline-flex items-center justify-center rounded-xl border border-slate-800 bg-[#101622] p-2 text-slate-300 transition hover:border-emerald-500/40 hover:text-emerald-300"
          >
            <Bell className="h-4 w-4" />
            {unreadCount > 0 ? (
              <span className="absolute -top-1 -right-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-rose-500 px-1 font-mono text-[10px] font-bold text-white shadow-[0_0_10px_rgba(244,63,94,0.6)]">
                {unreadCount > 9 ? "9+" : unreadCount}
              </span>
            ) : null}
          </button>

          <AnimatePresence>
            {notifOpen ? (
              <motion.div
                initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 8, scale: 0.97 }}
                animate={prefersReduced ? { opacity: 1 } : { opacity: 1, y: 0, scale: 1 }}
                exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: 6, scale: 0.97 }}
                transition={{ duration: 0.16, ease: "easeOut" }}
                className="st-glass absolute right-0 mt-2 w-80 rounded-2xl p-3"
              >
                <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                  <span className="text-xs font-semibold text-slate-100">
                    Security Notifications ({unreadCount} unread)
                  </span>
                  {unreadCount > 0 ? (
                    <button
                      type="button"
                      onClick={() => void handleMarkAllRead()}
                      className="inline-flex items-center gap-1 text-[11px] text-emerald-400 hover:text-emerald-300"
                    >
                      <CheckCheck className="h-3.5 w-3.5" />
                      <span>Mark all read</span>
                    </button>
                  ) : null}
                </div>

                <div className="mt-2 max-h-64 space-y-2 overflow-y-auto">
                  {notifications.length === 0 ? (
                    <p className="py-4 text-center text-xs text-slate-400">
                      No security notifications yet.
                    </p>
                  ) : (
                    notifications.map((n) => (
                      <div
                        key={n.id}
                        className={cn(
                          "rounded-xl border p-2.5 text-xs transition-colors",
                          n.is_read
                            ? "border-slate-800/70 bg-[#06080d]/70 text-slate-400"
                            : "border-emerald-500/30 bg-emerald-500/8 text-slate-200",
                        )}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <Badge
                            tone={n.severity === "critical" || n.severity === "high" ? "red" : "blue"}
                          >
                            {n.severity}
                          </Badge>
                          {!n.is_read ? (
                            <button
                              type="button"
                              onClick={() => void handleMarkRead(n.id)}
                              className="text-[10px] text-sky-300 hover:underline"
                            >
                              Mark read
                            </button>
                          ) : null}
                        </div>
                        <p className="mt-1 font-medium text-slate-100">{n.title}</p>
                        <p className="mt-0.5 line-clamp-2 text-[11px] text-slate-400">{n.message}</p>
                      </div>
                    ))
                  )}
                </div>
              </motion.div>
            ) : null}
          </AnimatePresence>
        </div>

        <div
          className="hidden items-center gap-2 rounded-full border border-slate-800 bg-[#05070b] px-3 py-1.5 text-xs sm:inline-flex"
          title="Live FastAPI /api/ready connectivity"
        >
          <span
            className={cn(
              "h-2 w-2 rounded-full",
              backendHealthy === true && "bg-emerald-400 shadow-[0_0_8px_#34d399]",
              backendHealthy === false && "bg-rose-400",
              backendHealthy === null && "animate-pulse bg-sky-400",
            )}
          />
          <span className="font-mono text-[11px] text-slate-300">
            {backendHealthy === true
              ? "API Ready"
              : backendHealthy === false
                ? "API Offline"
                : "Checking API"}
          </span>
        </div>

        <button
          type="button"
          onClick={() => {
            onRefresh();
            void loadNotifications();
          }}
          disabled={isLoading}
          className="inline-flex items-center gap-1.5 rounded-xl border border-slate-800 bg-[#101622] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-emerald-500/40 hover:text-emerald-300 disabled:cursor-not-allowed disabled:opacity-60 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
        >
          <RefreshCw className={cn("h-3.5 w-3.5", isLoading && "animate-spin text-emerald-400")} />
          <span className="hidden sm:inline">Refresh</span>
        </button>

        <button
          type="button"
          onClick={onSignOut}
          aria-label="Sign out"
          className="inline-flex items-center gap-1.5 rounded-xl border border-slate-800 bg-[#101622] px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-rose-500/40 hover:text-rose-300 focus:outline-none focus:ring-2 focus:ring-rose-500/40"
        >
          <LogOut className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Sign Out</span>
        </button>
      </div>
    </header>
  );
}
