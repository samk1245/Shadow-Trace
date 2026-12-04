import { AnimatePresence, motion } from "framer-motion";
import { useCallback, useEffect, useState } from "react";
import { AppShell } from "./components/layout/AppShell";
import { ModuleBlueprintView } from "./features/modules/ModuleBlueprintView";
import { OverviewWorkspace } from "./features/overview/OverviewWorkspace";
import { ApiClientError, systemApi } from "./lib/api";
import { NAV_SECTIONS, type NavSectionId } from "./types/navigation";
import type {
  ArchitectureStatusResponse,
  HealthResponse,
  ReadinessResponse,
} from "./types/system";

export function App() {
  const [activeSection, setActiveSection] = useState<NavSectionId>("overview");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [readiness, setReadiness] = useState<ReadinessResponse | null>(null);
  const [architecture, setArchitecture] = useState<ArchitectureStatusResponse | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadSystemStatus = useCallback(async () => {
    setIsLoading(true);
    setError(null);

    try {
      const [healthData, readinessData, architectureData] = await Promise.all([
        systemApi.getHealth(),
        systemApi.getReadiness(),
        systemApi.getArchitecture(),
      ]);
      setHealth(healthData);
      setReadiness(readinessData);
      setArchitecture(architectureData);
    } catch (err) {
      const message =
        err instanceof ApiClientError
          ? err.message
          : "Unexpected error while loading ShadowTrace telemetry.";
      setError(message);
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSystemStatus();
  }, [loadSystemStatus]);

  const currentSection =
    NAV_SECTIONS.find((item) => item.id === activeSection) ?? NAV_SECTIONS[0];

  const backendHealthy = error
    ? false
    : readiness
      ? readiness.status === "ready"
      : null;

  return (
    <AppShell
      activeSection={activeSection}
      currentSection={currentSection}
      onSelectSection={setActiveSection}
      sidebarCollapsed={sidebarCollapsed}
      onToggleCollapse={() => setSidebarCollapsed((prev) => !prev)}
      mobileOpen={mobileOpen}
      onOpenMobile={() => setMobileOpen(true)}
      onCloseMobile={() => setMobileOpen(false)}
      backendHealthy={backendHealthy}
      isLoading={isLoading}
      onRefresh={() => void loadSystemStatus()}
    >
      <AnimatePresence mode="wait">
        <motion.div
          key={activeSection}
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -4 }}
          transition={{ duration: 0.16, ease: "easeOut" }}
        >
          {activeSection === "overview" ? (
            <OverviewWorkspace
              health={health}
              readiness={readiness}
              architecture={architecture}
              isLoading={isLoading}
              error={error}
              onRetry={() => void loadSystemStatus()}
              onNavigateModule={setActiveSection}
            />
          ) : (
            <ModuleBlueprintView
              section={currentSection}
              onReturnOverview={() => setActiveSection("overview")}
            />
          )}
        </motion.div>
      </AnimatePresence>
    </AppShell>
  );
}

export default App;
