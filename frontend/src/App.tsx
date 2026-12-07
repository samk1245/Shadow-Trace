import { AnimatePresence, motion } from "framer-motion";
import { useCallback, useEffect, useState } from "react";
import { AppShell } from "./components/layout/AppShell";
import { AiAssistantWorkspace } from "./features/ai-assistant/AiAssistantWorkspace";
import { AuthScreen } from "./features/auth/AuthScreen";
import { EmailIntelligenceWorkspace } from "./features/email-intelligence/EmailIntelligenceWorkspace";
import { FileAnalyzerWorkspace } from "./features/file-analyzer/FileAnalyzerWorkspace";
import { IncidentReportsWorkspace } from "./features/incident-reports/IncidentReportsWorkspace";
import { LoginMonitoringWorkspace } from "./features/login-monitoring/LoginMonitoringWorkspace";
import { OverviewWorkspace } from "./features/overview/OverviewWorkspace";
import { SettingsWorkspace } from "./features/settings/SettingsWorkspace";
import { ThreatIntelligenceWorkspace } from "./features/threat-intelligence/ThreatIntelligenceWorkspace";
import { UrlAnalyzerWorkspace } from "./features/url-analyzer/UrlAnalyzerWorkspace";
import {
  ApiClientError,
  authApi,
  setSessionExpiredListener,
  systemApi,
  tokenStorage,
} from "./lib/api";
import type { AuthResponse, UserMeResponse } from "./types/auth";
import type { AssistantGroundingTarget } from "./types/intelligence";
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
  const [assistantTarget, setAssistantTarget] = useState<AssistantGroundingTarget | null>(null);
  const [urlPrefill, setUrlPrefill] = useState<{ url: string; nonce: number } | null>(null);
  const [threatLookupPrefill, setThreatLookupPrefill] = useState<{
    query: string;
    nonce: number;
  } | null>(null);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [readiness, setReadiness] = useState<ReadinessResponse | null>(null);
  const [architecture, setArchitecture] = useState<ArchitectureStatusResponse | null>(null);
  const [isLoadingSystem, setIsLoadingSystem] = useState(true);
  const [systemError, setSystemError] = useState<string | null>(null);

  const [sessionState, setSessionState] = useState<UserMeResponse | null>(null);
  const [isRestoringSession, setIsRestoringSession] = useState(() =>
    Boolean(tokenStorage.getAccessToken()),
  );
  const [sessionNotice, setSessionNotice] = useState<string | null>(null);

  const loadSystemStatus = useCallback(async () => {
    setIsLoadingSystem(true);
    setSystemError(null);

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
      setSystemError(message);
    } finally {
      setIsLoadingSystem(false);
    }
  }, []);

  const restoreSession = useCallback(async () => {
    const token = tokenStorage.getAccessToken();
    if (!token) {
      setSessionState(null);
      setIsRestoringSession(false);
      return;
    }

    setIsRestoringSession(true);
    try {
      const me = await authApi.getMe();
      setSessionState(me);
      setSessionNotice(null);
    } catch {
      tokenStorage.clear();
      setSessionState(null);
    } finally {
      setIsRestoringSession(false);
    }
  }, []);

  useEffect(() => {
    setSessionExpiredListener(() => {
      setSessionState(null);
      setSessionNotice("Your session expired or was revoked. Please sign in again.");
      setActiveSection("overview");
    });
    return () => setSessionExpiredListener(null);
  }, []);

  useEffect(() => {
    void loadSystemStatus();
    void restoreSession();
  }, [loadSystemStatus, restoreSession]);

  const handleAuthenticated = useCallback((auth: AuthResponse) => {
    setSessionState({
      user: auth.user,
      active_workspace: auth.active_workspace,
      active_role: auth.active_role,
      workspaces: auth.workspaces,
    });
    setSessionNotice(null);
    setActiveSection("overview");
  }, []);

  const handleSignOut = useCallback(async () => {
    try {
      await authApi.logout();
    } catch {
      tokenStorage.clear();
    }
    setSessionState(null);
    setActiveSection("overview");
  }, []);

  const handleSwitchWorkspace = useCallback(async (workspaceId: string) => {
    try {
      const switched = await authApi.switchWorkspace(workspaceId);
      setSessionState({
        user: switched.user,
        active_workspace: switched.active_workspace,
        active_role: switched.active_role,
        workspaces: switched.workspaces,
      });
    } catch (err) {
      if (err instanceof ApiClientError) {
        setSystemError(err.message);
      }
    }
  }, []);

  const refreshAll = useCallback(async () => {
    await Promise.all([loadSystemStatus(), restoreSession()]);
  }, [loadSystemStatus, restoreSession]);

  const handleOpenAssistant = useCallback(
    (contextType: AssistantGroundingTarget["contextType"], contextId?: string) => {
      setAssistantTarget({ contextType, contextId, nonce: Date.now() });
      setActiveSection("ai-assistant");
    },
    [],
  );

  const handlePivotToUrlLab = useCallback((url: string) => {
    setUrlPrefill({ url, nonce: Date.now() });
    setActiveSection("url-analyzer");
  }, []);

  const handlePivotToThreatLookup = useCallback((query: string) => {
    setThreatLookupPrefill({ query, nonce: Date.now() });
    setActiveSection("threat-intelligence");
  }, []);

  if (isRestoringSession) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#080a0e] text-sm text-slate-300">
        Verifying ShadowTrace session...
      </div>
    );
  }

  if (!sessionState) {
    return (
      <AuthScreen
        health={health}
        readiness={readiness}
        systemError={systemError}
        isCheckingSystem={isLoadingSystem}
        sessionNotice={sessionNotice}
        onRetrySystem={() => void loadSystemStatus()}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  const currentSection =
    NAV_SECTIONS.find((item) => item.id === activeSection) ?? NAV_SECTIONS[0];

  const backendHealthy = systemError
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
      isLoading={isLoadingSystem}
      onRefresh={() => void refreshAll()}
      activeWorkspace={sessionState.active_workspace}
      activeRole={sessionState.active_role}
      workspaces={sessionState.workspaces}
      onSwitchWorkspace={(id) => void handleSwitchWorkspace(id)}
      onSignOut={() => void handleSignOut()}
    >
      <AnimatePresence mode="wait">
        <motion.div
          key={`${activeSection}-${sessionState.active_workspace.id}`}
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -4 }}
          transition={{ duration: 0.16, ease: "easeOut" }}
        >
          {activeSection === "overview" ? (
            <OverviewWorkspace
              user={sessionState.user}
              activeWorkspace={sessionState.active_workspace}
              activeRole={sessionState.active_role}
              health={health}
              readiness={readiness}
              architecture={architecture}
              isLoading={isLoadingSystem}
              error={systemError}
              onRetry={() => void loadSystemStatus()}
              onNavigateModule={setActiveSection}
              onPivotThreatLookup={handlePivotToThreatLookup}
            />
          ) : activeSection === "url-analyzer" ? (
            <UrlAnalyzerWorkspace
              activeRole={sessionState.active_role}
              prefillUrl={urlPrefill}
              onAskAi={(id) => handleOpenAssistant("url", id)}
              onLookupDomain={handlePivotToThreatLookup}
            />
          ) : activeSection === "file-analyzer" ? (
            <FileAnalyzerWorkspace
              activeRole={sessionState.active_role}
              onAskAi={(id) => handleOpenAssistant("file", id)}
              onLookupHash={handlePivotToThreatLookup}
            />
          ) : activeSection === "email-intelligence" ? (
            <EmailIntelligenceWorkspace
              activeRole={sessionState.active_role}
              onAskAi={(id) => handleOpenAssistant("email", id)}
              onInspectUrl={handlePivotToUrlLab}
            />
          ) : activeSection === "login-monitoring" ? (
            <LoginMonitoringWorkspace
              activeRole={sessionState.active_role}
              onAskAi={(batchId) => handleOpenAssistant("login", batchId)}
              onLookupIp={handlePivotToThreatLookup}
            />
          ) : activeSection === "threat-intelligence" ? (
            <ThreatIntelligenceWorkspace
              activeRole={sessionState.active_role}
              prefillLookup={threatLookupPrefill}
            />
          ) : activeSection === "ai-assistant" ? (
            <AiAssistantWorkspace initialContext={assistantTarget} />
          ) : activeSection === "incident-reports" ? (
            <IncidentReportsWorkspace
              activeRole={sessionState.active_role}
              onAskAi={(id) => handleOpenAssistant("incident", id)}
            />
          ) : (
            <SettingsWorkspace
              activeRole={sessionState.active_role}
              currentUserId={sessionState.user.id}
              onWorkspaceUpdated={async () => {
                const me = await authApi.getMe();
                setSessionState(me);
              }}
              onSignedOutAll={() => {
                tokenStorage.clear();
                setSessionState(null);
                setSessionNotice("All sessions have been signed out.");
              }}
            />
          )}
        </motion.div>
      </AnimatePresence>
    </AppShell>
  );
}

export default App;
