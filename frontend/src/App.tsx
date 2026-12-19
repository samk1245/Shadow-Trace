import { motion, useReducedMotion } from "framer-motion";
import { Suspense, lazy, useCallback, useEffect, useState } from "react";
import { AppShell } from "./components/layout/AppShell";
import { ErrorBoundary } from "./components/ui/ErrorBoundary";
import { BrandLoader, SkeletonCard } from "./components/ui/MotionPrimitives";
import { AuthScreen } from "./features/auth/AuthScreen";
import { OverviewWorkspace } from "./features/overview/OverviewWorkspace";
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

// Lazy-load secondary feature workspaces to keep initial bundle lean and 60 FPS
const UrlAnalyzerWorkspace = lazy(() =>
  import("./features/url-analyzer/UrlAnalyzerWorkspace").then((m) => ({
    default: m.UrlAnalyzerWorkspace,
  })),
);
const FileAnalyzerWorkspace = lazy(() =>
  import("./features/file-analyzer/FileAnalyzerWorkspace").then((m) => ({
    default: m.FileAnalyzerWorkspace,
  })),
);
const EmailIntelligenceWorkspace = lazy(() =>
  import("./features/email-intelligence/EmailIntelligenceWorkspace").then((m) => ({
    default: m.EmailIntelligenceWorkspace,
  })),
);
const LoginMonitoringWorkspace = lazy(() =>
  import("./features/login-monitoring/LoginMonitoringWorkspace").then((m) => ({
    default: m.LoginMonitoringWorkspace,
  })),
);
const ThreatIntelligenceWorkspace = lazy(() =>
  import("./features/threat-intelligence/ThreatIntelligenceWorkspace").then((m) => ({
    default: m.ThreatIntelligenceWorkspace,
  })),
);
const AiAssistantWorkspace = lazy(() =>
  import("./features/ai-assistant/AiAssistantWorkspace").then((m) => ({
    default: m.AiAssistantWorkspace,
  })),
);
const IncidentReportsWorkspace = lazy(() =>
  import("./features/incident-reports/IncidentReportsWorkspace").then((m) => ({
    default: m.IncidentReportsWorkspace,
  })),
);
const SettingsWorkspace = lazy(() =>
  import("./features/settings/SettingsWorkspace").then((m) => ({
    default: m.SettingsWorkspace,
  })),
);

export function App() {
  const prefersReduced = useReducedMotion();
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
    return <BrandLoader message="Verifying ShadowTrace session..." />;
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

  const wsId = sessionState.active_workspace.id;

  return (
    <AppShell
      activeSection={activeSection}
      currentSection={currentSection}
      onSelectSection={setActiveSection}
      onPivotLookup={handlePivotToThreatLookup}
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
      <div className="st-perspective">
        <motion.div
          key={`${activeSection}-${wsId}`}
          initial={
            prefersReduced
              ? { opacity: 1 }
              : { opacity: 0, y: 8 }
          }
          animate={
            prefersReduced ? { opacity: 1 } : { opacity: 1, y: 0 }
          }
          transition={{ duration: prefersReduced ? 0 : 0.18, ease: [0.22, 1, 0.36, 1] }}
        >
            <ErrorBoundary
              key={`${activeSection}-${wsId}`}
              scope={currentSection.label}
              onReset={() => setActiveSection("overview")}
            >
              <Suspense
                fallback={
                  <div className="space-y-4">
                    <SkeletonCard rows={3} />
                    <SkeletonCard rows={5} />
                  </div>
                }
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
                  workspaceId={wsId}
                  prefillUrl={urlPrefill}
                  onAskAi={(id) => handleOpenAssistant("url", id)}
                  onLookupDomain={handlePivotToThreatLookup}
                />
              ) : activeSection === "file-analyzer" ? (
                <FileAnalyzerWorkspace
                  activeRole={sessionState.active_role}
                  workspaceId={wsId}
                  onAskAi={(id) => handleOpenAssistant("file", id)}
                  onLookupHash={handlePivotToThreatLookup}
                />
              ) : activeSection === "email-intelligence" ? (
                <EmailIntelligenceWorkspace
                  activeRole={sessionState.active_role}
                  workspaceId={wsId}
                  onAskAi={(id) => handleOpenAssistant("email", id)}
                  onInspectUrl={handlePivotToUrlLab}
                />
              ) : activeSection === "login-monitoring" ? (
                <LoginMonitoringWorkspace
                  activeRole={sessionState.active_role}
                  workspaceId={wsId}
                  onAskAi={(batchId) => handleOpenAssistant("login", batchId)}
                  onLookupIp={handlePivotToThreatLookup}
                />
              ) : activeSection === "threat-intelligence" ? (
                <ThreatIntelligenceWorkspace
                  activeRole={sessionState.active_role}
                  workspaceId={wsId}
                  prefillLookup={threatLookupPrefill}
                />
              ) : activeSection === "ai-assistant" ? (
                <AiAssistantWorkspace initialContext={assistantTarget} />
              ) : activeSection === "incident-reports" ? (
                <IncidentReportsWorkspace
                  activeRole={sessionState.active_role}
                  workspaceId={wsId}
                  onAskAi={(id) => handleOpenAssistant("incident", id)}
                />
              ) : (
                <SettingsWorkspace
                  activeRole={sessionState.active_role}
                  currentUserId={sessionState.user.id}
                  currentUserName={sessionState.user.full_name}
                  currentUserEmail={sessionState.user.email}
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
              </Suspense>
            </ErrorBoundary>
        </motion.div>
      </div>
    </AppShell>
  );
}

export default App;
