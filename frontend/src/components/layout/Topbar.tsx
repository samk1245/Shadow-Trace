import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import {
  Activity,
  ArrowRight,
  Bell,
  BookmarkCheck,
  CheckCheck,
  Clock,
  Command,
  FileSearch,
  Globe,
  History,
  Loader2,
  LogOut,
  MailWarning,
  Menu,
  Radar,
  RefreshCw,
  ScrollText,
  Search,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { activityApi, notificationsApi, searchApi } from "../../lib/api";
import { cn } from "../../lib/cn";
import { useEvidenceVault, useSearchHistory } from "../../lib/investigationStore";
import type { RoleName, WorkspaceMembershipSummary, WorkspaceSummary } from "../../types/auth";
import type {
  ActivityCategory,
  GlobalSearchMatch,
  NotificationItem,
  RecentRecordItem,
  SearchHistoryItem,
} from "../../types/intelligence";
import { NAV_SECTIONS, type NavSectionDefinition, type NavSectionId } from "../../types/navigation";
import { Badge } from "../ui/Badge";
import { ModalDialog, Tooltip } from "../ui/MotionPrimitives";
import { ThemeToggle } from "../ui/ThemeToggle";

interface TopbarProps {
  currentSection: NavSectionDefinition;
  onSelectSection: (section: NavSectionId) => void;
  onPivotLookup?: (query: string) => void;
  onOpenRecord?: (
    module: ActivityCategory,
    recordId: string,
    meta?: { title?: string; subtitle?: string; verdict?: string },
  ) => void;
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
  liveTelemetryEnabled?: boolean;
  notifyMinSeverity?: "info" | "warning" | "high" | "critical";
}

const MODULE_ICON: Record<ActivityCategory, typeof Globe> = {
  url: Globe,
  file: FileSearch,
  email: MailWarning,
  login: Activity,
  ioc: Radar,
  incident: ShieldAlert,
  audit: ScrollText,
};

const SEV_RANK: Record<string, number> = {
  info: 1,
  warning: 2,
  high: 3,
  critical: 4,
};

export function Topbar({
  currentSection,
  onSelectSection,
  onPivotLookup,
  onOpenRecord,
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
  liveTelemetryEnabled = true,
  notifyMinSeverity = "info",
}: TopbarProps) {
  const prefersReduced = useReducedMotion();
  const [notifOpen, setNotifOpen] = useState(false);
  const [commandOpen, setCommandOpen] = useState(false);
  const [commandQuery, setCommandQuery] = useState("");
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [notifFilter, setNotifFilter] = useState<"all" | "unread" | "high">("all");
  const [liveToast, setLiveToast] = useState<NotificationItem | null>(null);
  const knownNotifIdsRef = useRef<Set<string>>(new Set());
  const initializedNotifsRef = useRef(false);
  const notifContainerRef = useRef<HTMLDivElement | null>(null);

  const [globalResults, setGlobalResults] = useState<GlobalSearchMatch[]>([]);
  const [globalSearching, setGlobalSearching] = useState(false);
  const [serverSearchHistory, setServerSearchHistory] = useState<SearchHistoryItem[]>([]);
  const [recentRecords, setRecentRecords] = useState<RecentRecordItem[]>([]);

  const { items: vaultItems } = useEvidenceVault(activeWorkspace.id);
  const {
    history: localSearchHistory,
    recordSearch,
    clearHistory: clearLocalSearchHistory,
  } = useSearchHistory(activeWorkspace.id);

  const applyNotificationSnapshot = useCallback(
    (items: NotificationItem[], nextUnread: number) => {
      if (initializedNotifsRef.current) {
        const minRank = SEV_RANK[notifyMinSeverity] ?? 1;
        const freshHigh = items.find(
          (item) =>
            !item.is_read &&
            !knownNotifIdsRef.current.has(item.id) &&
            (SEV_RANK[item.severity] ?? 1) >= Math.max(minRank, 3),
        );
        if (freshHigh) {
          setLiveToast(freshHigh);
        }
      }
      knownNotifIdsRef.current = new Set(items.map((n) => n.id));
      initializedNotifsRef.current = true;
      setNotifications(items);
      setUnreadCount(nextUnread);
    },
    [notifyMinSeverity],
  );

  const loadNotifications = useCallback(async () => {
    try {
      const res = await notificationsApi.list(false);
      applyNotificationSnapshot(res.items ?? [], res.unread_count ?? 0);
    } catch {
      // Ignore transient offline errors on bell indicator
    }
  }, [applyNotificationSnapshot]);

  useEffect(() => {
    initializedNotifsRef.current = false;
    knownNotifIdsRef.current = new Set();
    void loadNotifications();
  }, [loadNotifications, activeWorkspace.id]);

  // Real-time SSE stream with automatic polling fallback when tab is visible
  useEffect(() => {
    if (!liveTelemetryEnabled) {
      return;
    }
    let unsubscribeSse: (() => void) | null = null;
    let sseFailed = false;

    const isTestEnv = typeof import.meta !== "undefined" && import.meta.env?.MODE === "test";
    if (!isTestEnv && typeof ReadableStream !== "undefined") {
      unsubscribeSse = notificationsApi.subscribeStream(
        (payload) => {
          applyNotificationSnapshot(payload.items ?? [], payload.unread_count ?? 0);
        },
        () => {
          sseFailed = true;
        },
      );
    }

    const timer = window.setInterval(() => {
      if (
        (sseFailed || isTestEnv) &&
        typeof document !== "undefined" &&
        document.visibilityState === "visible"
      ) {
        void loadNotifications();
      }
    }, 20000);

    return () => {
      unsubscribeSse?.();
      window.clearInterval(timer);
    };
  }, [applyNotificationSnapshot, liveTelemetryEnabled, loadNotifications, activeWorkspace.id]);

  // Auto-dismiss live toast after 7s
  useEffect(() => {
    if (!liveToast) {
      return;
    }
    const timer = window.setTimeout(() => setLiveToast(null), 7000);
    return () => window.clearTimeout(timer);
  }, [liveToast]);

  // Global Cmd/Ctrl+K command palette shortcut
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCommandOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  // Load persisted search history & recently accessed records when Command Palette opens
  useEffect(() => {
    if (!commandOpen) {
      return;
    }
    let cancelled = false;
    void Promise.all([
      searchApi.getHistory(8).catch(() => null),
      activityApi.listRecentRecords(6).catch(() => null),
    ]).then(([hist, recent]) => {
      if (cancelled) {
        return;
      }
      setServerSearchHistory(hist?.items ?? []);
      setRecentRecords(recent?.items ?? []);
    });
    return () => {
      cancelled = true;
    };
  }, [commandOpen, activeWorkspace.id]);

  // Debounced live global workspace search inside Command Palette
  useEffect(() => {
    const trimmed = commandQuery.trim();
    if (!commandOpen || trimmed.length < 2) {
      setGlobalResults([]);
      setGlobalSearching(false);
      return;
    }
    setGlobalSearching(true);
    let cancelled = false;
    const handle = window.setTimeout(() => {
      void searchApi
        .global({ q: trimmed, limitPerModule: 4, recordHistory: false })
        .then((res) => {
          if (!cancelled) {
            setGlobalResults(res?.matches ?? []);
          }
        })
        .catch(() => {
          if (!cancelled) {
            setGlobalResults([]);
          }
        })
        .finally(() => {
          if (!cancelled) {
            setGlobalSearching(false);
          }
        });
    }, 220);

    return () => {
      cancelled = true;
      window.clearTimeout(handle);
    };
  }, [commandOpen, commandQuery]);

  // Close notification popover on outside click or Escape
  useEffect(() => {
    if (!notifOpen) {
      return;
    }
    const handlePointer = (e: MouseEvent) => {
      if (notifContainerRef.current && !notifContainerRef.current.contains(e.target as Node)) {
        setNotifOpen(false);
      }
    };
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setNotifOpen(false);
      }
    };
    window.addEventListener("mousedown", handlePointer);
    window.addEventListener("keydown", handleKey);
    return () => {
      window.removeEventListener("mousedown", handlePointer);
      window.removeEventListener("keydown", handleKey);
    };
  }, [notifOpen]);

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

  async function handleClearRead() {
    try {
      await notificationsApi.clearRead();
      await loadNotifications();
    } catch {
      // Ignore
    }
  }

  async function handleDismissNotification(id: string) {
    try {
      await notificationsApi.dismiss(id);
      await loadNotifications();
    } catch {
      // Ignore
    }
  }

  const filteredNotifications = useMemo(() => {
    const minRank = SEV_RANK[notifyMinSeverity] ?? 1;
    return notifications.filter((n) => {
      if (notifFilter === "unread" && n.is_read) {
        return false;
      }
      if (notifFilter === "high" && n.severity !== "high" && n.severity !== "critical") {
        return false;
      }
      if (notifFilter === "all" && minRank > 1 && (SEV_RANK[n.severity] ?? 1) < minRank) {
        return false;
      }
      return true;
    });
  }, [notifFilter, notifications, notifyMinSeverity]);

  const hasReadNotifications = useMemo(
    () => notifications.some((n) => n.is_read),
    [notifications],
  );

  const filteredSections = useMemo(() => {
    const q = commandQuery.trim().toLowerCase();
    if (!q) {
      return NAV_SECTIONS;
    }
    return NAV_SECTIONS.filter(
      (s) =>
        s.label.toLowerCase().includes(q) ||
        s.endpoint.toLowerCase().includes(q) ||
        s.description.toLowerCase().includes(q),
    );
  }, [commandQuery]);

  // Merge server search history and local history cleanly without duplicates
  const mergedHistoryQueries = useMemo(() => {
    const seen = new Set<string>();
    const out: Array<{ query: string; id?: string; resultCount?: number }> = [];
    for (const item of serverSearchHistory) {
      const k = item.query.toLowerCase();
      if (!seen.has(k)) {
        seen.add(k);
        out.push({ query: item.query, id: item.id, resultCount: item.result_count });
      }
    }
    for (const q of localSearchHistory) {
      const k = q.toLowerCase();
      if (!seen.has(k)) {
        seen.add(k);
        out.push({ query: q });
      }
    }
    return out.slice(0, 10);
  }, [localSearchHistory, serverSearchHistory]);

  function handleCommandSubmit(e: FormEvent) {
    e.preventDefault();
    const trimmed = commandQuery.trim();
    if (!trimmed) {
      return;
    }
    if (filteredSections.length === 1 && globalResults.length === 0) {
      onSelectSection(filteredSections[0].id);
      setCommandOpen(false);
      setCommandQuery("");
      return;
    }
    if (trimmed.length >= 2) {
      recordSearch(trimmed);
      void searchApi.global({ q: trimmed, limitPerModule: 3, recordHistory: true }).catch(() => {});
      if (onPivotLookup) {
        onPivotLookup(trimmed);
      }
      setCommandOpen(false);
      setCommandQuery("");
    }
  }

  function handleSelectHistoryItem(item: string) {
    recordSearch(item);
    if (onPivotLookup) {
      onPivotLookup(item);
      setCommandOpen(false);
      setCommandQuery("");
    } else {
      setCommandQuery(item);
    }
  }

  async function handleClearAllSearchHistory() {
    clearLocalSearchHistory();
    setServerSearchHistory([]);
    try {
      await searchApi.clearHistory();
    } catch {
      // Ignore offline errors
    }
  }

  function handleOpenGlobalMatch(match: GlobalSearchMatch) {
    const trimmed = commandQuery.trim();
    if (trimmed.length >= 2) {
      recordSearch(trimmed);
      void searchApi.global({ q: trimmed, limitPerModule: 3, recordHistory: true }).catch(() => {});
    }
    if (onOpenRecord) {
      onOpenRecord(match.module, match.record_id, {
        title: match.title,
        subtitle: match.subtitle,
        verdict: match.verdict_or_severity,
      });
    } else if (onPivotLookup) {
      onPivotLookup(match.title);
    }
    setCommandOpen(false);
    setCommandQuery("");
  }

  function handleOpenRecentRecord(rec: RecentRecordItem) {
    if (onOpenRecord) {
      onOpenRecord(rec.entity_type, rec.entity_id, {
        title: rec.title,
        subtitle: rec.subtitle,
        verdict: rec.verdict_or_severity,
      });
    }
    setCommandOpen(false);
    setCommandQuery("");
  }

  return (
    <>
      <header className="st-glass-overlay sticky top-0 z-30 flex h-16 items-center justify-between gap-3 border-x-0 border-t-0 border-b border-slate-800/80 px-4 sm:px-6 lg:px-8">
        <div className="flex min-w-0 items-center gap-3">
          <button
            type="button"
            onClick={onOpenMobileMenu}
            aria-label="Open navigation menu"
            className="inline-flex shrink-0 rounded-lg border border-slate-800 bg-[#0b1018] p-2 text-slate-300 transition hover:border-emerald-500/40 hover:text-white lg:hidden"
          >
            <Menu className="h-4 w-4" />
          </button>

          <div className="flex min-w-0 items-baseline gap-3">
            <h1 className="truncate font-[var(--font-display)] text-base font-bold tracking-tight text-slate-50 sm:text-lg">
              {currentSection.label}
            </h1>
            <span className="hidden truncate font-mono text-[11px] text-slate-500 2xl:inline">
              {currentSection.endpoint}
            </span>
          </div>
        </div>

        <div className="relative flex shrink-0 items-center gap-2">
          <button
            type="button"
            onClick={() => setCommandOpen(true)}
            aria-label="Quick command and IOC search"
            className="hidden shrink-0 items-center gap-2 whitespace-nowrap rounded-lg border border-slate-800 bg-[#080c13] px-2.5 py-1.5 text-xs text-slate-400 transition hover:border-emerald-500/40 hover:text-slate-200 md:inline-flex"
          >
            <Search className="h-3.5 w-3.5 text-emerald-400" />
            <span className="hidden xl:inline">Global Search</span>
            <kbd className="inline-flex items-center gap-0.5 rounded border border-slate-700/80 bg-[#0d131d] px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
              <Command className="h-2.5 w-2.5" />K
            </kbd>
          </button>

          {workspaces.length > 0 ? (
            <div className="hidden shrink-0 items-center gap-1.5 rounded-lg border border-slate-800 bg-[#080c13] px-2.5 py-1 xl:flex">
              <select
                aria-label="Active workspace"
                value={activeWorkspace.id}
                onChange={(e) => onSwitchWorkspace(e.target.value)}
                className="max-w-[130px] bg-transparent text-xs font-medium text-slate-200 focus:outline-none"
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
              <Badge tone="emerald" className="px-1.5 py-0 text-[10px]">
                {activeRole}
              </Badge>
            </div>
          ) : null}

          <Tooltip content="Open Evidence Vault & Case Notes">
            <button
              type="button"
              onClick={onOpenVault}
              aria-label="Evidence Vault"
              className="relative inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-800 bg-[#0c111a] px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-400/40 hover:text-cyan-200"
            >
              <BookmarkCheck className="h-3.5 w-3.5 text-cyan-400" />
              <span className="hidden sm:inline">Vault</span>
              {vaultItems.length > 0 ? (
                <span className="flex h-4 min-w-4 items-center justify-center rounded bg-cyan-500/20 px-1 font-mono text-[10px] font-semibold text-cyan-200">
                  {vaultItems.length}
                </span>
              ) : null}
            </button>
          </Tooltip>

          <div ref={notifContainerRef} className="relative shrink-0">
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
              className="relative inline-flex items-center justify-center rounded-lg border border-slate-800 bg-[#0c111a] p-2 text-slate-300 transition hover:border-emerald-500/40 hover:text-emerald-300"
            >
              <Bell className="h-3.5 w-3.5" />
              {unreadCount > 0 ? (
                <span className="absolute -top-1 -right-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-orange-500 px-1 font-mono text-[10px] font-bold text-slate-950">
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
                  transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}
                  className="st-glass-overlay absolute right-0 mt-2 w-84 max-w-[calc(100vw-2rem)] rounded-xl p-3"
                >
                  <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                    <span className="font-[var(--font-display)] text-xs font-semibold text-slate-100">
                      Security Notifications ({unreadCount} unread)
                    </span>
                    <div className="flex items-center gap-2">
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
                      {hasReadNotifications ? (
                        <button
                          type="button"
                          onClick={() => void handleClearRead()}
                          title="Clear read notifications"
                          className="inline-flex items-center gap-1 text-[11px] text-slate-400 hover:text-rose-300"
                        >
                          <Trash2 className="h-3 w-3" />
                          <span>Clear read</span>
                        </button>
                      ) : null}
                    </div>
                  </div>

                  <div className="mt-2 flex items-center gap-1.5">
                    {(
                      [
                        { id: "all", label: "All" },
                        { id: "unread", label: "Unread" },
                        { id: "high", label: "High / Critical" },
                      ] as const
                    ).map((f) => (
                      <button
                        key={f.id}
                        type="button"
                        onClick={() => setNotifFilter(f.id)}
                        className={cn(
                          "rounded-md px-2 py-0.5 text-[10px] font-medium transition",
                          notifFilter === f.id
                            ? "bg-emerald-500/18 text-emerald-300"
                            : "bg-slate-900/50 text-slate-400 hover:text-slate-200",
                        )}
                      >
                        {f.label}
                      </button>
                    ))}
                  </div>

                  <div className="mt-2 max-h-64 space-y-2 overflow-y-auto">
                    {filteredNotifications.length === 0 ? (
                      <p className="py-5 text-center text-xs text-slate-400">
                        {notifications.length === 0
                          ? "No security notifications yet."
                          : "No notifications match this filter."}
                      </p>
                    ) : (
                      filteredNotifications.map((n) => (
                        <div
                          key={n.id}
                          className={cn(
                            "rounded-lg border border-l-2 p-2.5 text-xs transition-colors",
                            n.is_read
                              ? "border-slate-800/70 border-l-slate-700 bg-[#06090f]/75 text-slate-400"
                              : "border-emerald-500/25 border-l-emerald-400 bg-emerald-500/7 text-slate-200",
                          )}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <Badge
                              tone={
                                n.severity === "critical" || n.severity === "high" ? "orange" : "cyan"
                              }
                            >
                              {n.severity}
                            </Badge>
                            <div className="flex items-center gap-2">
                              {n.incident_id ? (
                                <button
                                  type="button"
                                  onClick={() => {
                                    if (onOpenRecord && n.incident_id) {
                                      onOpenRecord("incident", n.incident_id, {
                                        title: n.title,
                                        subtitle: n.message,
                                        verdict: n.severity,
                                      });
                                    } else {
                                      onSelectSection("incident-reports");
                                    }
                                    setNotifOpen(false);
                                  }}
                                  className="text-[10px] text-emerald-300 hover:underline"
                                >
                                  View Incident
                                </button>
                              ) : null}
                              {!n.is_read ? (
                                <button
                                  type="button"
                                  onClick={() => void handleMarkRead(n.id)}
                                  className="text-[10px] text-cyan-300 hover:underline"
                                >
                                  Mark read
                                </button>
                              ) : null}
                              <button
                                type="button"
                                aria-label={`Dismiss ${n.title}`}
                                onClick={() => void handleDismissNotification(n.id)}
                                className="rounded p-0.5 text-slate-500 transition hover:text-rose-300"
                              >
                                <X className="h-3 w-3" />
                              </button>
                            </div>
                          </div>
                          <p className="mt-1 font-medium text-slate-100">{n.title}</p>
                          <p className="mt-0.5 line-clamp-2 text-[11px] text-slate-400">
                            {n.message}
                          </p>
                        </div>
                      ))
                    )}
                  </div>
                </motion.div>
              ) : null}
            </AnimatePresence>
          </div>

          <div
            className="hidden shrink-0 items-center gap-2 whitespace-nowrap rounded-lg border border-slate-800 bg-[#080c13] px-2.5 py-1.5 text-xs sm:inline-flex"
            title="Live FastAPI /api/ready connectivity"
          >
            <span
              className={cn(
                "h-2 w-2 rounded-full",
                backendHealthy === true && "bg-emerald-400",
                backendHealthy === false && "bg-rose-400",
                backendHealthy === null && "animate-pulse bg-cyan-400",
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

          <ThemeToggle compact />

          <button
            type="button"
            onClick={() => {
              onRefresh();
              void loadNotifications();
            }}
            disabled={isLoading}
            aria-label="Refresh telemetry"
            className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-800 bg-[#0c111a] px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-emerald-500/40 hover:text-emerald-300 disabled:cursor-not-allowed disabled:opacity-60 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
          >
            <RefreshCw className={cn("h-3.5 w-3.5", isLoading && "animate-spin text-emerald-400")} />
            <span className="hidden sm:inline">Refresh</span>
          </button>

          <button
            type="button"
            onClick={onSignOut}
            aria-label="Sign out"
            className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-800 bg-[#0c111a] px-2.5 py-1.5 text-xs font-medium text-slate-300 transition hover:border-rose-500/40 hover:text-rose-300 focus:outline-none focus:ring-2 focus:ring-rose-500/40"
          >
            <LogOut className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Sign Out</span>
          </button>
        </div>
      </header>

      {/* Live Incoming Alert Toast */}
      <AnimatePresence>
        {liveToast ? (
          <motion.div
            initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: -12 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -12 }}
            transition={{ duration: 0.2 }}
            role="status"
            className="st-glass-overlay fixed top-20 right-5 z-40 w-84 max-w-[calc(100vw-2rem)] rounded-xl border border-orange-500/40 p-3.5 text-xs shadow-xl"
          >
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-orange-400" />
                <Badge tone="orange">{liveToast.severity.toUpperCase()}</Badge>
                <span className="font-mono text-[10px] text-slate-400">Live Alert</span>
              </div>
              <button
                type="button"
                aria-label="Dismiss live alert toast"
                onClick={() => setLiveToast(null)}
                className="text-slate-500 hover:text-slate-200"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
            <p className="mt-1.5 font-medium text-slate-100">{liveToast.title}</p>
            <p className="mt-0.5 line-clamp-2 text-[11px] text-slate-400">{liveToast.message}</p>
            {liveToast.incident_id ? (
              <button
                type="button"
                onClick={() => {
                  if (onOpenRecord && liveToast.incident_id) {
                    onOpenRecord("incident", liveToast.incident_id, {
                      title: liveToast.title,
                      verdict: liveToast.severity,
                    });
                  }
                  setLiveToast(null);
                }}
                className="mt-2 inline-flex items-center gap-1 text-[11px] font-medium text-emerald-300 hover:underline"
              >
                <span>Open Incident</span>
                <ArrowRight className="h-3 w-3" />
              </button>
            ) : null}
          </motion.div>
        ) : null}
      </AnimatePresence>

      <ModalDialog
        open={commandOpen}
        onClose={() => setCommandOpen(false)}
        title="Global Search & Command Palette"
        subtitle="Search URLs, files, emails, IOCs, incidents, logins, or jump directly to a workspace."
        maxWidthClass="max-w-2xl"
      >
        <form onSubmit={handleCommandSubmit} className="space-y-4">
          <div className="relative">
            <Search className="pointer-events-none absolute top-3 left-3 h-4 w-4 text-emerald-400" />
            <input
              type="text"
              autoFocus
              value={commandQuery}
              onChange={(e) => setCommandQuery(e.target.value)}
              placeholder="Type a module name or an IOC (domain, IP, SHA-256, incident, email)..."
              className="w-full rounded-lg border border-slate-700/80 bg-[#06090f] py-2.5 pr-9 pl-9 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-400/60 focus:outline-none"
            />
            {globalSearching ? (
              <Loader2 className="absolute top-3 right-3 h-4 w-4 animate-spin text-emerald-400" />
            ) : null}
          </div>

          {onPivotLookup && commandQuery.trim().length >= 2 ? (
            <button
              type="submit"
              className="flex w-full items-center justify-between rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-3.5 py-2.5 text-left text-xs text-cyan-200 transition hover:bg-cyan-500/18"
            >
              <span className="inline-flex items-center gap-2 font-mono">
                <Radar className="h-3.5 w-3.5 text-cyan-300" />
                <span>Pivot &ldquo;{commandQuery.trim()}&rdquo; in Threat Intelligence</span>
              </span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          ) : null}

          {/* Live Global Workspace Search Results */}
          {commandQuery.trim().length >= 2 ? (
            <div className="space-y-2">
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span className="font-medium">
                  Workspace Matches ({globalResults.length})
                </span>
                {globalSearching ? <span className="font-mono text-[10px]">Searching...</span> : null}
              </div>
              {!globalSearching && globalResults.length === 0 ? (
                <p className="rounded-lg border border-slate-800/80 bg-[#06090f] px-3 py-2.5 text-xs text-slate-400">
                  No direct database records matched &ldquo;{commandQuery.trim()}&rdquo;.
                </p>
              ) : (
                <div className="max-h-52 space-y-1 overflow-y-auto">
                  {globalResults.map((match) => {
                    const Icon = MODULE_ICON[match.module] ?? Radar;
                    return (
                      <button
                        key={`${match.module}:${match.record_id}:${match.title}`}
                        type="button"
                        onClick={() => handleOpenGlobalMatch(match)}
                        className="flex w-full items-center justify-between gap-3 rounded-lg border border-slate-800/70 bg-[#080c13] px-3 py-2 text-left text-xs transition hover:border-emerald-500/35 hover:bg-[#0d131d]"
                      >
                        <div className="flex min-w-0 items-center gap-2.5">
                          <Icon className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                          <div className="min-w-0">
                            <p className="truncate font-mono text-xs text-slate-100">
                              {match.title}
                            </p>
                            <p className="truncate text-[11px] text-slate-400">{match.subtitle}</p>
                          </div>
                        </div>
                        <div className="flex shrink-0 items-center gap-1.5">
                          <Badge tone="neutral">{match.module.toUpperCase()}</Badge>
                          <Badge
                            tone={
                              match.verdict_or_severity === "malicious" ||
                              match.verdict_or_severity === "critical" ||
                              match.verdict_or_severity === "high" ||
                              match.verdict_or_severity === "anomalous"
                                ? "red"
                                : match.verdict_or_severity === "suspicious" ||
                                    match.verdict_or_severity === "medium"
                                  ? "orange"
                                  : "emerald"
                            }
                          >
                            {match.verdict_or_severity}
                          </Badge>
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          ) : null}

          {/* Persisted Search History */}
          {mergedHistoryQueries.length > 0 ? (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span className="inline-flex items-center gap-1.5 font-medium">
                  <Clock className="h-3 w-3 text-cyan-400" />
                  <span>Recent Threat Pivots & Searches</span>
                </span>
                <button
                  type="button"
                  onClick={() => void handleClearAllSearchHistory()}
                  className="text-[10px] text-slate-500 transition hover:text-slate-300"
                >
                  Clear history
                </button>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {mergedHistoryQueries.map((item) => (
                  <button
                    key={item.query}
                    type="button"
                    onClick={() => handleSelectHistoryItem(item.query)}
                    className="rounded-md border border-slate-800 bg-[#0b1018] px-2 py-1 font-mono text-[11px] text-slate-300 transition hover:border-emerald-400/50 hover:text-emerald-200"
                  >
                    {item.query}
                  </button>
                ))}
              </div>
            </div>
          ) : null}

          {/* Recently Accessed Records */}
          {!commandQuery.trim() && recentRecords.length > 0 ? (
            <div className="space-y-1.5">
              <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-400">
                <History className="h-3 w-3 text-emerald-400" />
                <span>Recently Accessed Records</span>
              </div>
              <div className="max-h-36 space-y-1 overflow-y-auto">
                {recentRecords.map((rec) => {
                  const Icon = MODULE_ICON[rec.entity_type] ?? Radar;
                  return (
                    <button
                      key={rec.id}
                      type="button"
                      onClick={() => handleOpenRecentRecord(rec)}
                      className="flex w-full items-center justify-between gap-2 rounded-lg border border-transparent bg-[#080c13]/70 px-3 py-1.5 text-left text-xs transition hover:border-slate-800 hover:bg-[#0d131d]"
                    >
                      <div className="flex min-w-0 items-center gap-2">
                        <Icon className="h-3.5 w-3.5 shrink-0 text-cyan-400" />
                        <span className="truncate font-mono text-[11px] text-slate-200">
                          {rec.title}
                        </span>
                      </div>
                      <Badge tone="neutral">{rec.entity_type.toUpperCase()}</Badge>
                    </button>
                  );
                })}
              </div>
            </div>
          ) : null}

          <div className="max-h-48 space-y-1 overflow-y-auto border-t border-slate-800/70 pt-2">
            {filteredSections.map((sec) => (
              <button
                key={sec.id}
                type="button"
                onClick={() => {
                  onSelectSection(sec.id);
                  setCommandOpen(false);
                  setCommandQuery("");
                }}
                className="flex w-full items-center justify-between rounded-lg border border-transparent px-3 py-2 text-left text-xs transition hover:border-slate-800 hover:bg-[#0b1018]"
              >
                <div>
                  <p className="font-medium text-slate-100">{sec.label}</p>
                  <p className="font-mono text-[10px] text-slate-500">{sec.endpoint}</p>
                </div>
                <ArrowRight className="h-3.5 w-3.5 text-slate-500" />
              </button>
            ))}
          </div>
        </form>
      </ModalDialog>
    </>
  );
}
