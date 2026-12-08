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
import type { ComponentType } from "react";
import { cn } from "../../lib/cn";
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
    title: "Threat Analyzers",
    ids: ["url-analyzer", "file-analyzer", "email-intelligence", "login-monitoring"],
  },
  {
    title: "Intelligence & AI",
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
}

export function Sidebar({
  activeSection,
  onSelectSection,
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const prefersReduced = useReducedMotion();

  const renderNavItems = (isCompact: boolean, layoutNamespace: string) => (
    <nav aria-label="Primary navigation" className="flex-1 space-y-4 overflow-y-auto px-3 py-4">
      {NAV_GROUPS.map((group) => {
        const items = NAV_SECTIONS.filter((s) => group.ids.includes(s.id));
        return (
          <div key={group.title} className="space-y-1">
            {!isCompact ? (
              <p className="px-3 pb-1 font-mono text-[10px] font-semibold uppercase tracking-widest text-slate-500">
                {group.title}
              </p>
            ) : null}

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
                    "group relative flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-left text-sm font-medium transition-all duration-150 focus:outline-none focus:ring-2 focus:ring-emerald-500/40",
                    isActive
                      ? "text-emerald-200"
                      : "text-slate-400 hover:translate-x-0.5 hover:bg-slate-800/45 hover:text-slate-100",
                    isCompact && "justify-center px-2 hover:translate-x-0",
                  )}
                >
                  {isActive ? (
                    <motion.span
                      layoutId={prefersReduced ? undefined : `${layoutNamespace}-active-bg`}
                      transition={{ type: "spring", stiffness: 360, damping: 32 }}
                      className="absolute inset-0 rounded-xl border border-emerald-500/30 bg-gradient-to-r from-emerald-500/14 via-emerald-500/8 to-cyan-500/5 shadow-[0_6px_20px_-10px_rgba(16,185,129,0.5)]"
                    />
                  ) : null}

                  {isActive ? (
                    <span
                      aria-hidden="true"
                      className="absolute left-0 top-2 bottom-2 z-10 w-0.5 rounded-full bg-gradient-to-b from-emerald-400 to-cyan-400"
                    />
                  ) : null}

                  <Icon
                    className={cn(
                      "relative z-10 h-4 w-4 shrink-0 transition-colors",
                      isActive ? "text-emerald-400" : "text-slate-400 group-hover:text-slate-200",
                    )}
                  />

                  {!isCompact ? (
                    <div className="relative z-10 flex min-w-0 flex-1 items-center justify-between gap-2">
                      <span className="truncate">{section.label}</span>
                      <span
                        className={cn(
                          "h-1.5 w-1.5 rounded-full transition-opacity",
                          isActive
                            ? "bg-emerald-400 shadow-[0_0_8px_#34d399]"
                            : "bg-emerald-400/50 opacity-50 group-hover:opacity-100",
                        )}
                      />
                    </div>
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
      {/* Desktop persistent sidebar */}
      <aside
        className={cn(
          "relative z-20 hidden lg:flex lg:flex-col lg:border-r lg:border-slate-800/75 lg:bg-[#06080d]/90 lg:backdrop-blur-xl lg:transition-[width] lg:duration-200",
          collapsed ? "lg:w-[76px]" : "lg:w-[268px]",
        )}
      >
        <div className="flex h-16 items-center justify-between border-b border-slate-800/80 px-4">
          <div className="flex items-center gap-2.5 overflow-hidden">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/10 text-emerald-400 shadow-[0_0_20px_-6px_rgba(16,185,129,0.5)]">
              <Shield className="h-4.5 w-4.5" />
            </div>
            {!collapsed ? (
              <div className="min-w-0">
                <p className="font-[var(--font-display)] text-sm font-bold tracking-tight text-slate-100">
                  ShadowTrace
                </p>
                <p className="font-mono text-[10px] uppercase tracking-widest text-cyan-300/90">
                  Threat Intel
                </p>
              </div>
            ) : null}
          </div>

          <button
            type="button"
            onClick={onToggleCollapse}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className="rounded-lg border border-slate-800 bg-slate-900/70 p-1.5 text-slate-400 transition hover:border-emerald-500/40 hover:text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
          >
            {collapsed ? (
              <ChevronRight className="h-4 w-4" />
            ) : (
              <ChevronLeft className="h-4 w-4" />
            )}
          </button>
        </div>

        {renderNavItems(collapsed, "desktop")}

        {!collapsed ? (
          <div className="border-t border-slate-800/80 p-4">
            <div className="st-glass-subtle rounded-xl p-3">
              <p className="font-[var(--font-display)] text-xs font-semibold text-slate-200">
                Cyber Investigation Suite
              </p>
              <p className="mt-1 text-[11px] leading-relaxed text-slate-400">
                URL, File, Email, Login ML, 3D Topology, AI Assistant & PDF Reports active.
              </p>
            </div>
          </div>
        ) : null}
      </aside>

      {/* Mobile & tablet slide-over drawer */}
      <AnimatePresence>
        {mobileOpen ? (
          <div className="fixed inset-0 z-50 lg:hidden">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={onCloseMobile}
              className="fixed inset-0 bg-black/75 backdrop-blur-xs"
            />
            <motion.aside
              initial={{ x: -280 }}
              animate={{ x: 0 }}
              exit={{ x: -280 }}
              transition={
                prefersReduced
                  ? { duration: 0 }
                  : { type: "spring", stiffness: 320, damping: 32 }
              }
              className="relative flex h-full w-72 flex-col border-r border-slate-800 bg-[#06080d]"
            >
              <div className="flex h-16 items-center justify-between border-b border-slate-800/80 px-4">
                <div className="flex items-center gap-2.5">
                  <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-emerald-500/35 bg-emerald-500/10 text-emerald-400">
                    <Shield className="h-4.5 w-4.5" />
                  </div>
                  <div>
                    <p className="font-[var(--font-display)] text-sm font-bold text-slate-100">
                      ShadowTrace
                    </p>
                    <p className="font-mono text-[10px] uppercase tracking-widest text-cyan-300/90">
                      Threat Intel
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
            </motion.aside>
          </div>
        ) : null}
      </AnimatePresence>
    </>
  );
}
