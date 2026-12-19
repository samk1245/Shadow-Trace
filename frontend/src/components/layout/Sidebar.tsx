import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import {
  Activity,
  Bot,
  ChevronLeft,
  ChevronRight,
  FileSearch,
  FileText,
  Globe,
  LayoutDashboard,
  MailWarning,
  Radar,
  Settings,
  Shield,
  X,
} from "lucide-react";
import { memo, type ComponentType } from "react";
import { cn } from "../../lib/cn";
import type { RoleName, WorkspaceMembershipSummary, WorkspaceSummary } from "../../types/auth";
import { NAV_SECTIONS, type NavSectionId } from "../../types/navigation";

const SECTION_ICONS: Record<NavSectionId, ComponentType<{ className?: string }>> = {
  overview: LayoutDashboard,
  "url-analyzer": Globe,
  "file-analyzer": FileSearch,
  "email-intelligence": MailWarning,
  "login-monitoring": Activity,
  "threat-intelligence": Radar,
  "ai-assistant": Bot,
  "incident-reports": FileText,
  settings: Settings,
};

const NAV_GROUPS: Array<{ title: string; ids: NavSectionId[] }> = [
  { title: "Command", ids: ["overview"] },
  {
    title: "Analyzers",
    ids: ["url-analyzer", "file-analyzer", "email-intelligence", "login-monitoring"],
  },
  {
    title: "Intelligence",
    ids: ["threat-intelligence", "ai-assistant", "incident-reports"],
  },
  { title: "Governance", ids: ["settings"] },
];

interface SidebarProps {
  activeSection: NavSectionId;
  onSelectSection: (section: NavSectionId) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  activeWorkspace?: WorkspaceSummary;
  activeRole?: RoleName;
  workspaces?: WorkspaceMembershipSummary[];
  onSwitchWorkspace?: (workspaceId: string) => void;
}

export const Sidebar = memo(function Sidebar({
  activeSection,
  onSelectSection,
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
  activeWorkspace,
  activeRole,
  workspaces,
  onSwitchWorkspace,
}: SidebarProps) {
  const prefersReduced = useReducedMotion();

  const renderNavItems = (isCompact: boolean, layoutNamespace: string) => (
    <nav aria-label="Primary navigation" className="flex-1 space-y-5 overflow-y-auto px-3 py-5">
      {NAV_GROUPS.map((group) => {
        const items = NAV_SECTIONS.filter((s) => group.ids.includes(s.id));
        return (
          <div key={group.title} className="space-y-1">
            {!isCompact ? (
              <p className="px-3 pb-1 font-mono text-[10px] font-semibold uppercase tracking-[0.18em] text-slate-500">
                {group.title}
              </p>
            ) : (
              <div className="mx-3 my-2 h-px bg-slate-800/70" />
            )}

            {items.map((section) => {
              const Icon = SECTION_ICONS[section.id];
              const isActive = activeSection === section.id;

              return (
                <button
                  key={section.id}
                  type="button"
                  onClick={() => {
                    onSelectSection(section.id);
                    onCloseMobile();
                  }}
                  title={isCompact ? section.label : undefined}
                  aria-current={isActive ? "page" : undefined}
                  className={cn(
                    "group relative flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left text-[13px] font-medium transition-all duration-150 focus:outline-none focus:ring-2 focus:ring-emerald-500/40",
                    isActive
                      ? "text-emerald-200"
                      : "text-slate-400 hover:translate-x-0.5 hover:bg-slate-800/35 hover:text-slate-100",
                    isCompact && "justify-center px-2 hover:translate-x-0",
                  )}
                >
                  {isActive ? (
                    <motion.span
                      layoutId={prefersReduced ? undefined : `${layoutNamespace}-active-bg`}
                      transition={{ type: "spring", stiffness: 360, damping: 32 }}
                      className="absolute inset-0 rounded-lg border border-emerald-500/30 bg-gradient-to-r from-emerald-500/14 via-emerald-500/7 to-cyan-500/5"
                    />
                  ) : null}

                  {isActive ? (
                    <span
                      aria-hidden="true"
                      className="absolute top-1.5 bottom-1.5 left-0 z-10 w-0.5 rounded-r-full bg-gradient-to-b from-emerald-400 via-lime-400 to-cyan-400"
                    />
                  ) : null}

                  <Icon
                    className={cn(
                      "relative z-10 h-4 w-4 shrink-0 transition-colors",
                      isActive ? "text-emerald-400" : "text-slate-500 group-hover:text-slate-200",
                    )}
                  />

                  {!isCompact ? (
                    <span className="relative z-10 flex min-w-0 flex-1 items-center justify-between gap-2">
                      <span className="truncate">{section.label}</span>
                      {isActive ? (
                        <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-400 shadow-[0_0_8px_#34d399]" />
                      ) : null}
                    </span>
                  ) : null}
                </button>
              );
            })}
          </div>
        );
      })}
    </nav>
  );

  return (
    <>
      <aside
        className={cn(
          "relative z-20 hidden lg:flex lg:flex-col lg:border-r lg:border-[var(--st-border)] lg:bg-[var(--st-bg-subtle)] lg:transition-[width] lg:duration-200",
          collapsed ? "lg:w-[74px]" : "lg:w-[252px]",
        )}
      >
        <div className="flex h-16 items-center justify-between border-b border-slate-800/80 px-4">
          <div className="flex items-center gap-2.5 overflow-hidden">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-emerald-500/35 bg-emerald-500/10 text-emerald-400">
              <Shield className="h-4 w-4" />
            </div>
            {!collapsed ? (
              <div className="min-w-0">
                <p className="font-[var(--font-display)] text-sm font-bold tracking-tight text-slate-100">
                  Shadow<span className="text-emerald-400">Trace</span>
                </p>
                <p className="font-mono text-[9px] uppercase tracking-[0.2em] text-cyan-300/80">
                  Cyber Intel
                </p>
              </div>
            ) : null}
          </div>

          <button
            type="button"
            onClick={onToggleCollapse}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className="rounded-md border border-slate-800 bg-[#0b1018] p-1.5 text-slate-400 transition hover:border-emerald-500/40 hover:text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
          >
            {collapsed ? (
              <ChevronRight className="h-3.5 w-3.5" />
            ) : (
              <ChevronLeft className="h-3.5 w-3.5" />
            )}
          </button>
        </div>

        {renderNavItems(collapsed, "desktop")}

        {!collapsed ? (
          <div className="border-t border-slate-800/80 px-5 py-3.5">
            <div className="flex items-center justify-between font-mono text-[10px] text-slate-500">
              <span className="inline-flex items-center gap-1.5">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400/80" />
                <span>ZERO-EXECUTION</span>
              </span>
              <span className="text-slate-600">RBAC</span>
            </div>
          </div>
        ) : null}
      </aside>

      <AnimatePresence>
        {mobileOpen ? (
          <div className="fixed inset-0 z-50 lg:hidden">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={onCloseMobile}
              className="fixed inset-0 bg-black/75 backdrop-blur-sm"
            />
            <motion.aside
              initial={{ x: -272 }}
              animate={{ x: 0 }}
              exit={{ x: -272 }}
              transition={
                prefersReduced
                  ? { duration: 0 }
                  : { type: "spring", stiffness: 330, damping: 32 }
              }
              className="st-glass-overlay relative flex h-full w-68 flex-col border-r border-slate-800"
            >
              <div className="flex h-16 items-center justify-between border-b border-slate-800/80 px-4">
                <div className="flex items-center gap-2.5">
                  <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-500/35 bg-emerald-500/10 text-emerald-400">
                    <Shield className="h-4 w-4" />
                  </div>
                  <div>
                    <p className="font-[var(--font-display)] text-sm font-bold text-slate-100">
                      Shadow<span className="text-emerald-400">Trace</span>
                    </p>
                    <p className="font-mono text-[9px] uppercase tracking-[0.2em] text-cyan-300/80">
                      Cyber Intel
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={onCloseMobile}
                  aria-label="Close navigation menu"
                  className="rounded-lg border border-slate-800 p-1.5 text-slate-400 hover:text-slate-100"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
              {renderNavItems(false, "mobile")}
              {workspaces && workspaces.length > 0 && activeWorkspace && onSwitchWorkspace ? (
                <div className="border-t border-[var(--st-border)] px-4 py-3.5">
                  <label
                    htmlFor="mobile-workspace-select"
                    className="block font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500"
                  >
                    Active Workspace {activeRole ? `(${activeRole})` : ""}
                  </label>
                  <select
                    id="mobile-workspace-select"
                    value={activeWorkspace.id}
                    onChange={(e) => {
                      onSwitchWorkspace(e.target.value);
                      onCloseMobile();
                    }}
                    className="mt-1.5 w-full rounded-lg border border-slate-800 bg-[#080c13] px-2.5 py-2 text-xs font-medium text-slate-200 focus:border-emerald-500/50 focus:outline-none"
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
                </div>
              ) : null}
            </motion.aside>
          </div>
        ) : null}
      </AnimatePresence>
    </>
  );
});
