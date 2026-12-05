import type {
  AccountType,
  AuditLogListResponse,
  AuthResponse,
  RoleName,
  SessionsListResponse,
  UserMeResponse,
  WorkspaceMemberItem,
  WorkspaceSettingsResponse,
  WorkspaceSummary,
} from "../types/auth";
import type {
  ArchitectureStatusResponse,
  HealthResponse,
  ReadinessResponse,
} from "../types/system";
import type {
  ThreatClassification,
  UrlAnalysisListResponse,
  UrlAnalysisResponse,
} from "../types/urlAnalysis";

const API_BASE_URL =
  (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/+$/, "") || "/api";

const STORAGE_KEYS = {
  accessToken: "shadowtrace.access_token",
  refreshToken: "shadowtrace.refresh_token",
  workspaceId: "shadowtrace.workspace_id",
} as const;

const memoryStore = new Map<string, string>();

function hasUsableLocalStorage(): boolean {
  try {
    return (
      typeof window !== "undefined" &&
      typeof window.localStorage?.getItem === "function" &&
      typeof window.localStorage?.setItem === "function" &&
      typeof window.localStorage?.removeItem === "function"
    );
  } catch {
    return false;
  }
}

export const tokenStorage = {
  getAccessToken(): string | null {
    return hasUsableLocalStorage()
      ? window.localStorage.getItem(STORAGE_KEYS.accessToken)
      : (memoryStore.get(STORAGE_KEYS.accessToken) ?? null);
  },
  getRefreshToken(): string | null {
    return hasUsableLocalStorage()
      ? window.localStorage.getItem(STORAGE_KEYS.refreshToken)
      : (memoryStore.get(STORAGE_KEYS.refreshToken) ?? null);
  },
  getWorkspaceId(): string | null {
    return hasUsableLocalStorage()
      ? window.localStorage.getItem(STORAGE_KEYS.workspaceId)
      : (memoryStore.get(STORAGE_KEYS.workspaceId) ?? null);
  },
  setSession(accessToken: string, refreshToken: string, workspaceId: string): void {
    if (hasUsableLocalStorage()) {
      window.localStorage.setItem(STORAGE_KEYS.accessToken, accessToken);
      window.localStorage.setItem(STORAGE_KEYS.refreshToken, refreshToken);
      window.localStorage.setItem(STORAGE_KEYS.workspaceId, workspaceId);
      return;
    }
    memoryStore.set(STORAGE_KEYS.accessToken, accessToken);
    memoryStore.set(STORAGE_KEYS.refreshToken, refreshToken);
    memoryStore.set(STORAGE_KEYS.workspaceId, workspaceId);
  },
  clear(): void {
    if (hasUsableLocalStorage()) {
      window.localStorage.removeItem(STORAGE_KEYS.accessToken);
      window.localStorage.removeItem(STORAGE_KEYS.refreshToken);
      window.localStorage.removeItem(STORAGE_KEYS.workspaceId);
    }
    memoryStore.delete(STORAGE_KEYS.accessToken);
    memoryStore.delete(STORAGE_KEYS.refreshToken);
    memoryStore.delete(STORAGE_KEYS.workspaceId);
  },
};

type SessionExpiredListener = () => void;
let onSessionExpiredListener: SessionExpiredListener | null = null;
let inflightRefresh: Promise<AuthResponse | null> | null = null;

export function setSessionExpiredListener(listener: SessionExpiredListener | null): void {
  onSessionExpiredListener = listener;
}

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(message: string, status: number, code = "api_error") {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
  }
}

interface RequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  auth?: boolean;
  retryOn401?: boolean;
  timeoutMs?: number;
}

async function performFetch<T>(
  path: string,
  { method = "GET", body, auth = false, timeoutMs = 8000 }: RequestOptions,
): Promise<{ ok: boolean; status: number; payload: T | { error?: { message?: string; code?: string } } | null }> {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), timeoutMs);

  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (auth) {
    const accessToken = tokenStorage.getAccessToken();
    const workspaceId = tokenStorage.getWorkspaceId();
    if (accessToken) {
      headers.Authorization = `Bearer ${accessToken}`;
    }
    if (workspaceId) {
      headers["X-Workspace-ID"] = workspaceId;
    }
  }

  try {
    const response = await fetch(`${API_BASE_URL}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });

    const contentType = response.headers.get("content-type") ?? "";
    const isJson = contentType.includes("application/json");
    const payload = isJson ? await response.json() : null;
    return { ok: response.ok, status: response.status, payload };
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiClientError("Backend request timed out.", 408, "request_timeout");
    }
    throw new ApiClientError(
      "Unable to reach the ShadowTrace API service. Verify the backend is running on port 8000.",
      0,
      "network_unreachable",
    );
  } finally {
    window.clearTimeout(timeout);
  }
}

async function refreshSessionTokens(): Promise<AuthResponse | null> {
  if (inflightRefresh) {
    return inflightRefresh;
  }
  const refreshToken = tokenStorage.getRefreshToken();
  if (!refreshToken) {
    return null;
  }

  inflightRefresh = (async () => {
    try {
      const result = await performFetch<AuthResponse>("/auth/refresh", {
        method: "POST",
        body: { refresh_token: refreshToken },
        auth: false,
      });
      if (!result.ok || !result.payload || !("tokens" in result.payload)) {
        tokenStorage.clear();
        onSessionExpiredListener?.();
        return null;
      }
      const authData = result.payload as AuthResponse;
      tokenStorage.setSession(
        authData.tokens.access_token,
        authData.tokens.refresh_token,
        authData.active_workspace.id,
      );
      return authData;
    } catch {
      return null;
    } finally {
      inflightRefresh = null;
    }
  })();

  return inflightRefresh;
}

async function requestJson<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { auth = false, retryOn401 = true } = options;
  let result = await performFetch<T>(path, options);

  if (
    result.status === 401 &&
    auth &&
    retryOn401 &&
    path !== "/auth/refresh" &&
    path !== "/auth/login"
  ) {
    const refreshed = await refreshSessionTokens();
    if (refreshed) {
      result = await performFetch<T>(path, { ...options, retryOn401: false });
    }
  }

  if (!result.ok) {
    const errPayload = result.payload as { error?: { message?: string; code?: string } } | null;
    const errorMessage =
      errPayload?.error?.message ?? `Request to ${path} failed with HTTP ${result.status}.`;
    const errorCode = errPayload?.error?.code ?? "http_error";
    throw new ApiClientError(errorMessage, result.status, errorCode);
  }

  return result.payload as T;
}

export const systemApi = {
  getHealth: () => requestJson<HealthResponse>("/health"),
  getReadiness: () => requestJson<ReadinessResponse>("/ready"),
  getArchitecture: () => requestJson<ArchitectureStatusResponse>("/system/architecture"),
};

export const authApi = {
  async register(payload: {
    email: string;
    full_name: string;
    password: string;
    account_type: AccountType;
    workspace_name?: string;
  }): Promise<AuthResponse> {
    const data = await requestJson<AuthResponse>("/auth/register", {
      method: "POST",
      body: payload,
    });
    tokenStorage.setSession(
      data.tokens.access_token,
      data.tokens.refresh_token,
      data.active_workspace.id,
    );
    return data;
  },

  async login(payload: { email: string; password: string }): Promise<AuthResponse> {
    const data = await requestJson<AuthResponse>("/auth/login", {
      method: "POST",
      body: payload,
    });
    tokenStorage.setSession(
      data.tokens.access_token,
      data.tokens.refresh_token,
      data.active_workspace.id,
    );
    return data;
  },

  async logout(): Promise<void> {
    const refreshToken = tokenStorage.getRefreshToken();
    try {
      await requestJson<{ message: string }>("/auth/logout", {
        method: "POST",
        auth: true,
        retryOn401: false,
        body: refreshToken ? { refresh_token: refreshToken } : {},
      });
    } finally {
      tokenStorage.clear();
    }
  },

  logoutAll: (keepCurrent: boolean) =>
    requestJson<{ message: string }>(`/auth/logout-all?keep_current=${keepCurrent}`, {
      method: "POST",
      auth: true,
    }),

  getMe: () => requestJson<UserMeResponse>("/auth/me", { auth: true }),

  async switchWorkspace(workspaceId: string): Promise<AuthResponse> {
    const data = await requestJson<AuthResponse>("/auth/switch-workspace", {
      method: "POST",
      auth: true,
      body: { workspace_id: workspaceId },
    });
    tokenStorage.setSession(
      data.tokens.access_token,
      data.tokens.refresh_token,
      data.active_workspace.id,
    );
    return data;
  },

  getSessions: () => requestJson<SessionsListResponse>("/auth/sessions", { auth: true }),

  revokeSession: (sessionId: string) =>
    requestJson<{ message: string }>(`/auth/sessions/${sessionId}`, {
      method: "DELETE",
      auth: true,
    }),

  changePassword: (payload: { current_password: string; new_password: string }) =>
    requestJson<{ message: string }>("/auth/change-password", {
      method: "POST",
      auth: true,
      body: payload,
    }),
};

export const settingsApi = {
  getSettings: () => requestJson<WorkspaceSettingsResponse>("/settings", { auth: true }),

  updateWorkspace: (payload: { name?: string; account_type?: AccountType }) =>
    requestJson<WorkspaceSummary>("/settings/workspace", {
      method: "PATCH",
      auth: true,
      body: payload,
    }),

  getMembers: () => requestJson<WorkspaceMemberItem[]>("/settings/members", { auth: true }),

  addMember: (payload: { email: string; role: "admin" | "analyst" | "viewer" }) =>
    requestJson<WorkspaceMemberItem>("/settings/members", {
      method: "POST",
      auth: true,
      body: payload,
    }),

  updateMemberRole: (memberId: string, role: RoleName) =>
    requestJson<WorkspaceMemberItem>(`/settings/members/${memberId}`, {
      method: "PATCH",
      auth: true,
      body: { role },
    }),

  removeMember: (memberId: string) =>
    requestJson<{ message: string }>(`/settings/members/${memberId}`, {
      method: "DELETE",
      auth: true,
    }),

  getAuditLogs: (params: {
    page?: number;
    pageSize?: number;
    action?: string;
    status?: "success" | "failure" | "denied" | "";
  }) => {
    const search = new URLSearchParams();
    search.set("page", String(params.page ?? 1));
    search.set("page_size", String(params.pageSize ?? 20));
    if (params.action?.trim()) {
      search.set("action", params.action.trim());
    }
    if (params.status) {
      search.set("status", params.status);
    }
    return requestJson<AuditLogListResponse>(`/settings/audit-logs?${search.toString()}`, {
      auth: true,
    });
  },
};

export const urlAnalyzerApi = {
  analyze: (payload: { url: string; inspect_network?: boolean }) =>
    requestJson<UrlAnalysisResponse>("/analyze/url", {
      method: "POST",
      auth: true,
      timeoutMs: 12000,
      body: payload,
    }),

  getHistory: (params?: {
    page?: number;
    pageSize?: number;
    classification?: ThreatClassification | "";
  }) => {
    const search = new URLSearchParams();
    search.set("page", String(params?.page ?? 1));
    search.set("page_size", String(params?.pageSize ?? 10));
    if (params?.classification) {
      search.set("classification", params.classification);
    }
    return requestJson<UrlAnalysisListResponse>(`/analyze/url/history?${search.toString()}`, {
      auth: true,
    });
  },

  getDetail: (analysisId: string) =>
    requestJson<UrlAnalysisResponse>(`/analyze/url/${analysisId}`, {
      auth: true,
    }),
};
