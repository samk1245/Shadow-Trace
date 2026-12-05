import type { ReactNode } from "react";
import type { RoleName, WorkspaceMembershipSummary, WorkspaceSummary } from "../../types/auth";
import type { NavSectionDefinition, NavSectionId } from "../../types/navigation";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";

interface AppShellProps {
  activeSection: NavSectionId;
  currentSection: NavSectionDefinition;
  onSelectSection: (section: NavSectionId) => void;
  sidebarCollapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onOpenMobile: () => void;
  onCloseMobile: () => void;
  backendHealthy: boolean | null;
  isLoading: boolean;
  onRefresh: () => void;
  activeWorkspace: WorkspaceSummary;
  activeRole: RoleName;
  workspaces: WorkspaceMembershipSummary[];
  onSwitchWorkspace: (workspaceId: string) => void;
  onSignOut: () => void;
  children: ReactNode;
}

export function AppShell({
  activeSection,
  currentSection,
  onSelectSection,
  sidebarCollapsed,
  onToggleCollapse,
  mobileOpen,
  onOpenMobile,
  onCloseMobile,
  backendHealthy,
  isLoading,
  onRefresh,
  activeWorkspace,
  activeRole,
  workspaces,
  onSwitchWorkspace,
  onSignOut,
  children,
}: AppShellProps) {
  return (
    <div className="flex min-h-screen bg-[#080a0e] text-slate-100">
      <Sidebar
        activeSection={activeSection}
        onSelectSection={onSelectSection}
        collapsed={sidebarCollapsed}
        onToggleCollapse={onToggleCollapse}
        mobileOpen={mobileOpen}
        onCloseMobile={onCloseMobile}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar
          currentSection={currentSection}
          backendHealthy={backendHealthy}
          isLoading={isLoading}
          onRefresh={onRefresh}
          onOpenMobileMenu={onOpenMobile}
          activeWorkspace={activeWorkspace}
          activeRole={activeRole}
          workspaces={workspaces}
          onSwitchWorkspace={onSwitchWorkspace}
          onSignOut={onSignOut}
        />

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {children}
        </main>
      </div>
    </div>
  );
}
