import { AnimatePresence, motion } from "framer-motion";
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
  const renderNavItems = (isCompact: boolean) => (
    <nav aria-label="Primary navigation" className="flex-1 space-y-1 px-3 py-4">
      {NAV_SECTIONS.map((section) => {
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
              "group relative flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-left text-sm font-medium transition-colors duration-150 focus:outline-none focus:ring-2 focus:ring-emerald-500/40",
              isActive
                ? "bg-emerald-500/10 text-emerald-300"
                : "text-slate-400 hover:bg-slate-800/50 hover:text-slate-100",
              isCompact && "justify-center px-2",
            )}
          >
            {isActive ? (
              <span
                aria-hidden="true"
                className="absolute left-0 top-2 bottom-2 w-0.5 rounded-full bg-emerald-400"
              />
            ) : null}

            <Icon
              className={cn(
                "h-4 w-4 shrink-0 transition-colors",
                isActive ? "text-emerald-400" : "text-slate-400 group-hover:text-slate-200",
              )}
            />

              {!isCompact ? (
              <div className="flex min-w-0 flex-1 items-center justify-between gap-2">
                <span className="truncate">{section.label}</span>
                {section.targetPhase > 3 ? (
                  <span className="rounded-md border border-slate-800 bg-slate-900/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                    P{section.targetPhase}
                  </span>
                ) : (
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                )}
              </div>
            ) : null}
          </button>
        );
      })}
    </nav>
  );

  return (
    <>
      {/* Desktop persistent sidebar */}
      <aside
        className={cn(
          "hidden lg:flex lg:flex-col lg:border-r lg:border-slate-800/80 lg:bg-[#06070a]/95 lg:transition-[width] lg:duration-200",
          collapsed ? "lg:w-[76px]" : "lg:w-[264px]",
        )}
      >
        <div className="flex h-16 items-center justify-between border-b border-slate-800/80 px-4">
          <div className="flex items-center gap-2.5 overflow-hidden">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
              <Shield className="h-4.5 w-4.5" />
            </div>
            {!collapsed ? (
              <div className="min-w-0">
                <p className="font-[var(--font-display)] text-sm font-semibold tracking-tight text-slate-100">
                  ShadowTrace
                </p>
                <p className="font-mono text-[10px] uppercase tracking-widest text-emerald-400/90">
                  Threat Intel
                </p>
              </div>
            ) : null}
          </div>

          <button
            type="button"
            onClick={onToggleCollapse}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className="rounded-lg border border-slate-800 bg-slate-900/70 p-1.5 text-slate-400 transition hover:border-slate-700 hover:text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
          >
            {collapsed ? (
              <ChevronRight className="h-4 w-4" />
            ) : (
              <ChevronLeft className="h-4 w-4" />
            )}
          </button>
        </div>

        {renderNavItems(collapsed)}

        {!collapsed ? (
          <div className="border-t border-slate-800/80 p-4">
            <div className="rounded-xl border border-slate-800/80 bg-[#0d1017] p-3">
              <p className="text-xs font-medium text-slate-200">Phase 3 · URL Threat Analyzer</p>
              <p className="mt-1 text-[11px] leading-relaxed text-slate-400">
                Auth, RBAC, and SSRF-safe URL analysis active. P4–P8 modules show schema specs.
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
              className="fixed inset-0 bg-black/70 backdrop-blur-xs"
            />
            <motion.aside
              initial={{ x: -280 }}
              animate={{ x: 0 }}
              exit={{ x: -280 }}
              transition={{ type: "spring", stiffness: 320, damping: 32 }}
              className="relative flex h-full w-72 flex-col border-r border-slate-800 bg-[#06070a]"
            >
              <div className="flex h-16 items-center justify-between border-b border-slate-800/80 px-4">
                <div className="flex items-center gap-2.5">
                  <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
                    <Shield className="h-4.5 w-4.5" />
                  </div>
                  <div>
                    <p className="font-[var(--font-display)] text-sm font-semibold text-slate-100">
                      ShadowTrace
                    </p>
                    <p className="font-mono text-[10px] uppercase tracking-widest text-emerald-400/90">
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
              {renderNavItems(false)}
            </motion.aside>
          </div>
        ) : null}
      </AnimatePresence>
    </>
  );
}
