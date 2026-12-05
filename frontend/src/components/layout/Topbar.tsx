import { LogOut, Menu, RefreshCw } from "lucide-react";
import { cn } from "../../lib/cn";
import type { RoleName, WorkspaceMembershipSummary, WorkspaceSummary } from "../../types/auth";
import type { NavSectionDefinition } from "../../types/navigation";
import { Badge } from "../ui/Badge";

interface TopbarProps {
  currentSection: NavSectionDefinition;
  backendHealthy: boolean | null;
  isLoading: boolean;
  onRefresh: () => void;
  onOpenMobileMenu: () => void;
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
  activeWorkspace,
  activeRole,
  workspaces,
  onSwitchWorkspace,
  onSignOut,
}: TopbarProps) {
  const isModuleActive = currentSection.targetPhase <= 3;

  return (
    <header className="sticky top-0 z-30 flex h-16 items-center justify-between gap-3 border-b border-slate-800/80 bg-[#0a0c10]/85 px-4 backdrop-blur-md sm:px-6">
      <div className="flex min-w-0 items-center gap-3">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="inline-flex rounded-xl border border-slate-800 bg-slate-900/80 p-2 text-slate-300 transition hover:border-slate-700 hover:text-white lg:hidden"
        >
          <Menu className="h-4 w-4" />
        </button>

        <div className="flex min-w-0 items-center gap-2">
          <h1 className="truncate font-[var(--font-display)] text-base font-semibold tracking-tight text-slate-100 sm:text-lg">
            {currentSection.label}
          </h1>
          <Badge tone={isModuleActive ? "emerald" : "blue"} className="hidden sm:inline-flex">
            {isModuleActive
              ? `Active · Phase ${Math.max(2, currentSection.targetPhase)}`
              : `Blueprint · Phase ${currentSection.targetPhase}`}
          </Badge>
        </div>
      </div>

      <div className="flex items-center gap-2">
        {workspaces.length > 0 ? (
          <div className="hidden items-center gap-1.5 rounded-xl border border-slate-800 bg-[#06070a] px-2.5 py-1 md:flex">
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

        <div
          className="hidden items-center gap-2 rounded-full border border-slate-800 bg-[#06070a] px-3 py-1.5 text-xs sm:inline-flex"
          title="Live FastAPI /api/ready connectivity"
        >
          <span
            className={cn(
              "h-2 w-2 rounded-full",
              backendHealthy === true && "bg-emerald-400",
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
          onClick={onRefresh}
          disabled={isLoading}
          className="inline-flex items-center gap-1.5 rounded-xl border border-slate-800 bg-[#11151d] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-emerald-500/40 hover:text-emerald-300 disabled:cursor-not-allowed disabled:opacity-60 focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
        >
          <RefreshCw className={cn("h-3.5 w-3.5", isLoading && "animate-spin text-emerald-400")} />
          <span className="hidden sm:inline">Refresh</span>
        </button>

        <button
          type="button"
          onClick={onSignOut}
          aria-label="Sign out"
          className="inline-flex items-center gap-1.5 rounded-xl border border-slate-800 bg-[#11151d] px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-rose-500/40 hover:text-rose-300 focus:outline-none focus:ring-2 focus:ring-rose-500/40"
        >
          <LogOut className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Sign Out</span>
        </button>
      </div>
    </header>
  );
}
