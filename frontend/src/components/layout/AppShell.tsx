import { useState, type ReactNode } from "react";
import type { RoleName, WorkspaceMembershipSummary, WorkspaceSummary } from "../../types/auth";
import type { ActivityCategory } from "../../types/intelligence";
import type { NavSectionDefinition, NavSectionId } from "../../types/navigation";
import { EvidenceVaultDrawer } from "../investigation/EvidenceVaultDrawer";
import { AmbientBackdrop } from "../ui/AmbientBackdrop";
import { Footer } from "./Footer";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";

interface AppShellProps {
  activeSection: NavSectionId;
  currentSection: NavSectionDefinition;
  onSelectSection: (section: NavSectionId) => void;
  onPivotLookup?: (query: string) => void;
  onOpenRecord?: (
    module: ActivityCategory,
    recordId: string,
    meta?: { title?: string; subtitle?: string; verdict?: string },
  ) => void;
  liveTelemetryEnabled?: boolean;
  notifyMinSeverity?: "info" | "warning" | "high" | "critical";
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
  onPivotLookup,
  onOpenRecord,
  liveTelemetryEnabled,
  notifyMinSeverity,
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
  const [vaultOpen, setVaultOpen] = useState(false);

  return (
    <div className="relative flex min-h-screen overflow-x-hidden bg-[var(--st-bg)] text-[var(--st-text-primary)]">
      <AmbientBackdrop intensity="workspace" />

      <Sidebar
        activeSection={activeSection}
        onSelectSection={onSelectSection}
        collapsed={sidebarCollapsed}
        onToggleCollapse={onToggleCollapse}
        mobileOpen={mobileOpen}
        onCloseMobile={onCloseMobile}
        activeWorkspace={activeWorkspace}
        activeRole={activeRole}
        workspaces={workspaces}
        onSwitchWorkspace={onSwitchWorkspace}
      />

      <div className="relative z-10 flex min-w-0 flex-1 flex-col">
        <Topbar
          currentSection={currentSection}
          onSelectSection={onSelectSection}
          onPivotLookup={onPivotLookup}
          onOpenRecord={onOpenRecord}
          liveTelemetryEnabled={liveTelemetryEnabled}
          notifyMinSeverity={notifyMinSeverity}
          backendHealthy={backendHealthy}
          isLoading={isLoading}
          onRefresh={onRefresh}
          onOpenMobileMenu={onOpenMobile}
          onOpenVault={() => setVaultOpen(true)}
          activeWorkspace={activeWorkspace}
          activeRole={activeRole}
          workspaces={workspaces}
          onSwitchWorkspace={onSwitchWorkspace}
          onSignOut={onSignOut}
        />

        <main className="mx-auto w-full max-w-7xl min-w-0 flex-1 px-4 py-7 sm:px-6 lg:px-8">
          {children}
        </main>

        <Footer
          workspaceName={activeWorkspace.name}
          onJumpOverview={() => onSelectSection("overview")}
        />
      </div>

      <EvidenceVaultDrawer
        open={vaultOpen}
        onClose={() => setVaultOpen(false)}
        workspaceId={activeWorkspace.id}
        workspaceName={activeWorkspace.name}
        onNavigateSection={onSelectSection}
        onPivotLookup={onPivotLookup}
      />
    </div>
  );
}
