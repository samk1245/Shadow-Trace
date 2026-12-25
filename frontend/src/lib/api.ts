import type {
  EmailAnalysisListResponse,
  EmailAnalysisResponse,
  FileAnalysisListResponse,
  FileAnalysisResponse,
  LoginBatchListResponse,
  LoginEventListResponse,
  LoginLogAnalyzeResponse,
  MlModelsTelemetryResponse,
} from "../types/analyses";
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
  AssistantChatResponse,
  AssistantHistoryTurn,
  CorrelationRunResponse,
  DashboardOverviewResponse,
  IncidentListResponse,
  IncidentStatus,
  IocSource,
  IocType,
  NotificationListResponse,
  ReportListResponse,
  SecurityIncidentDetail,
  SeverityLevel,
  ThreatBulkImportResponse,
  ThreatGraphResponse,
  ThreatIndicatorItem,
  ThreatIndicatorListResponse,
  ThreatLookupResponse,
} from "../types/intelligence";
import type {
  ArchitectureStatusResponse,
  HealthResponse,
  ReadinessResponse,
} from "../types/system";
import type {
  ThreatClassification,
  UrlAnalysisListResponse,
  UrlAnalysisResponse,
  UrlBatchAnalyzeResponse,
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
const inflightGetRequests = new Map<string, Promise<unknown>>();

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

function buildAuthHeaders(auth: boolean): Record<string, string> {
  const headers: Record<string, string> = {};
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
  return headers;
}

async function performFetch<T>(
  path: string,
  { method = "GET", body, auth = false, timeoutMs = 10000 }: RequestOptions,
): Promise<{
  ok: boolean;
  status: number;
  payload: T | { error?: { message?: string; code?: string } } | null;
}> {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), timeoutMs);

  const isFormData = typeof FormData !== "undefined" && body instanceof FormData;
  const headers: Record<string, string> = {
    Accept: "application/json",
    ...buildAuthHeaders(auth),
  };
  if (body !== undefined && !isFormData) {
    headers["Content-Type"] = "application/json";
  }

  try {
    const response = await fetch(`${API_BASE_URL}${path}`, {
      method,
      headers,
      body:
        body === undefined
          ? undefined
          : isFormData
            ? (body as FormData)
            : JSON.stringify(body),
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

async function executeRequestJson<T>(path: string, options: RequestOptions = {}): Promise<T> {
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
    const errPayload = result.payload as {
      error?: {
        message?: string;
        code?: string;
        details?: Array<{ loc?: Array<string | number>; msg?: string }> | Record<string, unknown>;
      };
    } | null;
    let errorMessage =
      errPayload?.error?.message ?? `Request to ${path} failed with HTTP ${result.status}.`;
    if (Array.isArray(errPayload?.error?.details) && errPayload.error.details.length > 0) {
      const first = errPayload.error.details[0];
      if (first?.msg) {
        const field = Array.isArray(first.loc)
          ? String(first.loc[first.loc.length - 1] ?? "")
          : "";
        const cleanMsg = first.msg.replace(/^Value error,\s*/i, "");
        errorMessage = field ? `${field}: ${cleanMsg}` : cleanMsg;
      }
    }
    const errorCode = errPayload?.error?.code ?? "http_error";
    throw new ApiClientError(errorMessage, result.status, errorCode);
  }

  return result.payload as T;
}

async function requestJson<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = options.method ?? "GET";
  if (method !== "GET") {
    return executeRequestJson<T>(path, options);
  }

  const workspaceKey = options.auth ? (tokenStorage.getWorkspaceId() ?? "anon") : "public";
  const dedupeKey = `${workspaceKey}:${path}`;
  const existing = inflightGetRequests.get(dedupeKey);
  if (existing) {
    return existing as Promise<T>;
  }

  const pending = executeRequestJson<T>(path, options).finally(() => {
    inflightGetRequests.delete(dedupeKey);
  });
  inflightGetRequests.set(dedupeKey, pending);
  return pending;
}

async function requestBlob(path: string, retryOn401 = true): Promise<Blob> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    method: "GET",
    headers: buildAuthHeaders(true),
  });

  if (response.status === 401 && retryOn401) {
    const refreshed = await refreshSessionTokens();
    if (refreshed) {
      return requestBlob(path, false);
    }
  }

  if (!response.ok) {
    let message = `Download from ${path} failed with HTTP ${response.status}.`;
    try {
      const errData = (await response.json()) as { error?: { message?: string } };
      if (errData?.error?.message) {
        message = errData.error.message;
      }
    } catch {
      // Ignore non-JSON error bodies
    }
    throw new ApiClientError(message, response.status, "download_failed");
  }

  return response.blob();
}

export const systemApi = {
  getHealth: () => requestJson<HealthResponse>("/health"),
  getReadiness: () => requestJson<ReadinessResponse>("/ready"),
  getArchitecture: () => requestJson<ArchitectureStatusResponse>("/system/architecture"),
  getMlModels: () => requestJson<MlModelsTelemetryResponse>("/system/ml-models"),
  getWorkers: () =>
    requestJson<{
      enabled: boolean;
      running: boolean;
      interval_seconds: number;
      sweeps_completed: number;
      last_sweep_at: string | null;
    }>("/system/workers"),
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

  updateProfile: (payload: { full_name: string }) =>
    requestJson<UserMeResponse>("/auth/me", {
      method: "PATCH",
      auth: true,
      body: payload,
    }),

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

  exportAuditLogs: (
    format: "csv" | "json",
    params?: {
      action?: string;
      status?: "success" | "failure" | "denied" | "";
    },
  ) => {
    const search = new URLSearchParams();
    search.set("format", format);
    if (params?.action?.trim()) {
      search.set("action", params.action.trim());
    }
    if (params?.status) {
      search.set("status", params.status);
    }
    return requestBlob(`/settings/audit-logs/export?${search.toString()}`);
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

  analyzeBatch: (payload: { urls: string[]; inspect_network?: boolean }) =>
    requestJson<UrlBatchAnalyzeResponse>("/analyze/url/batch", {
      method: "POST",
      auth: true,
      timeoutMs: 30000,
      body: payload,
    }),

  getHistory: (params?: {
    page?: number;
    pageSize?: number;
    classification?: ThreatClassification | "";
    q?: string;
    sortBy?: "created_at" | "risk_score";
    sortDir?: "asc" | "desc";
  }) => {
    const search = new URLSearchParams();
    search.set("page", String(params?.page ?? 1));
    search.set("page_size", String(params?.pageSize ?? 10));
    if (params?.classification) {
      search.set("classification", params.classification);
    }
    if (params?.q?.trim()) {
      search.set("q", params.q.trim());
    }
    if (params?.sortBy) {
      search.set("sort_by", params.sortBy);
    }
    if (params?.sortDir) {
      search.set("sort_dir", params.sortDir);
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

export const fileAnalyzerApi = {
  analyze: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return requestJson<FileAnalysisResponse>("/analyze/file", {
      method: "POST",
      auth: true,
      timeoutMs: 20000,
      body: form,
    });
  },

  getHistory: (params?: {
    page?: number;
    pageSize?: number;
    classification?: ThreatClassification | "";
    q?: string;
    sortBy?: "created_at" | "risk_score" | "file_size_bytes";
    sortDir?: "asc" | "desc";
  }) => {
    const search = new URLSearchParams();
    search.set("page", String(params?.page ?? 1));
    search.set("page_size", String(params?.pageSize ?? 8));
    if (params?.classification) {
      search.set("classification", params.classification);
    }
    if (params?.q?.trim()) {
      search.set("q", params.q.trim());
    }
    if (params?.sortBy) {
      search.set("sort_by", params.sortBy);
    }
    if (params?.sortDir) {
      search.set("sort_dir", params.sortDir);
    }
    return requestJson<FileAnalysisListResponse>(`/analyze/file/history?${search.toString()}`, {
      auth: true,
    });
  },

  getDetail: (analysisId: string) =>
    requestJson<FileAnalysisResponse>(`/analyze/file/${analysisId}`, {
      auth: true,
    }),
};

export const emailAnalyzerApi = {
  analyzePaste: (rawEmail: string) =>
    requestJson<EmailAnalysisResponse>("/analyze/email", {
      method: "POST",
      auth: true,
      timeoutMs: 15000,
      body: { raw_email: rawEmail, source_type: "paste" },
    }),

  analyzeEml: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return requestJson<EmailAnalysisResponse>("/analyze/email/eml", {
      method: "POST",
      auth: true,
      timeoutMs: 15000,
      body: form,
    });
  },

  getHistory: (params?: {
    page?: number;
    pageSize?: number;
    classification?: ThreatClassification | "";
    q?: string;
    sortBy?: "created_at" | "risk_score";
    sortDir?: "asc" | "desc";
  }) => {
    const search = new URLSearchParams();
    search.set("page", String(params?.page ?? 1));
    search.set("page_size", String(params?.pageSize ?? 8));
    if (params?.classification) {
      search.set("classification", params.classification);
    }
    if (params?.q?.trim()) {
      search.set("q", params.q.trim());
    }
    if (params?.sortBy) {
      search.set("sort_by", params.sortBy);
    }
    if (params?.sortDir) {
      search.set("sort_dir", params.sortDir);
    }
    return requestJson<EmailAnalysisListResponse>(`/analyze/email/history?${search.toString()}`, {
      auth: true,
    });
  },

  getDetail: (analysisId: string) =>
    requestJson<EmailAnalysisResponse>(`/analyze/email/${analysisId}`, {
      auth: true,
    }),
};

export const loginAnalyzerApi = {
  analyzeCsv: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return requestJson<LoginLogAnalyzeResponse>("/analyze/login-logs", {
      method: "POST",
      auth: true,
      timeoutMs: 20000,
      body: form,
    });
  },

  getBatches: (limit = 15) =>
    requestJson<LoginBatchListResponse>(`/analyze/login-logs/batches?limit=${limit}`, {
      auth: true,
    }),

  getBatchDetail: (batchId: string) =>
    requestJson<LoginLogAnalyzeResponse>(`/analyze/login-logs/batches/${batchId}`, {
      auth: true,
    }),

  getEvents: (params?: {
    page?: number;
    pageSize?: number;
    batchId?: string;
    anomalousOnly?: boolean;
    username?: string;
  }) => {
    const search = new URLSearchParams();
    search.set("page", String(params?.page ?? 1));
    search.set("page_size", String(params?.pageSize ?? 25));
    if (params?.batchId) {
      search.set("batch_id", params.batchId);
    }
    if (params?.anomalousOnly) {
      search.set("anomalous_only", "true");
    }
    if (params?.username?.trim()) {
      search.set("username", params.username.trim());
    }
    return requestJson<LoginEventListResponse>(`/analyze/login-logs/events?${search.toString()}`, {
      auth: true,
    });
  },
};

export const dashboardApi = {
  getOverview: (days = 14) =>
    requestJson<DashboardOverviewResponse>(
      days === 14 ? "/dashboard/overview" : `/dashboard/overview?days=${days}`,
      { auth: true },
    ),
};

export const threatsApi = {
  list: (params?: {
    page?: number;
    pageSize?: number;
    q?: string;
    iocType?: IocType | "";
    severity?: SeverityLevel | "";
    source?: IocSource | "";
    confirmedOnly?: boolean;
    sortBy?: "last_seen_at" | "severity" | "confidence" | "ioc_value";
    sortDir?: "asc" | "desc";
  }) => {
    const search = new URLSearchParams();
    search.set("page", String(params?.page ?? 1));
    search.set("page_size", String(params?.pageSize ?? 15));
    if (params?.q?.trim()) {
      search.set("q", params.q.trim());
    }
    if (params?.iocType) {
      search.set("ioc_type", params.iocType);
    }
    if (params?.severity) {
      search.set("severity", params.severity);
    }
    if (params?.source) {
      search.set("source", params.source);
    }
    if (params?.confirmedOnly) {
      search.set("confirmed_only", "true");
    }
    if (params?.sortBy) {
      search.set("sort_by", params.sortBy);
    }
    if (params?.sortDir) {
      search.set("sort_dir", params.sortDir);
    }
    return requestJson<ThreatIndicatorListResponse>(`/threats?${search.toString()}`, {
      auth: true,
    });
  },

  create: (payload: {
    ioc_type: IocType;
    ioc_value: string;
    category: string;
    severity: SeverityLevel;
    confidence: number;
    is_confirmed_malicious: boolean;
    tags: string[];
    notes?: string;
  }) =>
    requestJson<ThreatIndicatorItem>("/threats", {
      method: "POST",
      auth: true,
      body: payload,
    }),

  update: (
    indicatorId: string,
    payload: {
      severity?: SeverityLevel;
      is_confirmed_malicious?: boolean;
      tags?: string[];
      notes?: string;
    },
  ) =>
    requestJson<ThreatIndicatorItem>(`/threats/${indicatorId}`, {
      method: "PATCH",
      auth: true,
      body: payload,
    }),

  remove: (indicatorId: string) =>
    requestJson<{ message: string }>(`/threats/${indicatorId}`, {
      method: "DELETE",
      auth: true,
    }),

  exportBlob: (params?: {
    format?: "csv" | "json";
    q?: string;
    iocType?: IocType | "";
    severity?: SeverityLevel | "";
    confirmedOnly?: boolean;
  }) => {
    const search = new URLSearchParams();
    search.set("format", params?.format ?? "csv");
    if (params?.q?.trim()) {
      search.set("q", params.q.trim());
    }
    if (params?.iocType) {
      search.set("ioc_type", params.iocType);
    }
    if (params?.severity) {
      search.set("severity", params.severity);
    }
    if (params?.confirmedOnly) {
      search.set("confirmed_only", "true");
    }
    return requestBlob(`/threats/export?${search.toString()}`);
  },

  getGraph: () => requestJson<ThreatGraphResponse>("/threats/graph", { auth: true }),

  correlate: () =>
    requestJson<CorrelationRunResponse>("/threats/correlate", {
      method: "POST",
      auth: true,
    }),

  lookup: (query: string, limitPerModule = 10) =>
    requestJson<ThreatLookupResponse>(
      `/threats/lookup?q=${encodeURIComponent(query)}&limit_per_module=${limitPerModule}`,
      { auth: true },
    ),

  importBulk: (payload: {
    raw_lines?: string;
    default_category?: string;
    default_severity?: SeverityLevel;
    is_confirmed_malicious?: boolean;
    tags?: string[];
    run_correlation?: boolean;
  }) =>
    requestJson<ThreatBulkImportResponse>("/threats/import", {
      method: "POST",
      auth: true,
      body: payload,
    }),
};

export const incidentsApi = {
  list: (params?: {
    page?: number;
    pageSize?: number;
    status?: IncidentStatus | "";
    severity?: SeverityLevel | "";
    q?: string;
    sortBy?: "created_at" | "risk_score" | "severity";
    sortDir?: "asc" | "desc";
  }) => {
    const search = new URLSearchParams();
    search.set("page", String(params?.page ?? 1));
    search.set("page_size", String(params?.pageSize ?? 15));
    if (params?.status) {
      search.set("status", params.status);
    }
    if (params?.severity) {
      search.set("severity", params.severity);
    }
    if (params?.q?.trim()) {
      search.set("q", params.q.trim());
    }
    if (params?.sortBy) {
      search.set("sort_by", params.sortBy);
    }
    if (params?.sortDir) {
      search.set("sort_dir", params.sortDir);
    }
    return requestJson<IncidentListResponse>(`/incidents?${search.toString()}`, {
      auth: true,
    });
  },

  getDetail: (incidentId: string) =>
    requestJson<SecurityIncidentDetail>(`/incidents/${incidentId}`, { auth: true }),

  create: (payload: {
    title: string;
    description: string;
    severity: SeverityLevel;
    risk_score: number;
    recommendations?: string[];
  }) =>
    requestJson<SecurityIncidentDetail>("/incidents", {
      method: "POST",
      auth: true,
      body: payload,
    }),

  update: (
    incidentId: string,
    payload: {
      status?: IncidentStatus;
      severity?: SeverityLevel;
      description?: string;
      recommendations?: string[];
    },
  ) =>
    requestJson<SecurityIncidentDetail>(`/incidents/${incidentId}`, {
      method: "PATCH",
      auth: true,
      body: payload,
    }),

  linkIocs: (incidentId: string, indicatorIds: string[], linkReason?: string) =>
    requestJson<SecurityIncidentDetail>(`/incidents/${incidentId}/iocs`, {
      method: "POST",
      auth: true,
      body: {
        indicator_ids: indicatorIds,
        link_reason: linkReason || "Manually linked during triage",
      },
    }),

  unlinkIoc: (incidentId: string, indicatorId: string) =>
    requestJson<SecurityIncidentDetail>(`/incidents/${incidentId}/iocs/${indicatorId}`, {
      method: "DELETE",
      auth: true,
    }),
};

export const reportsApi = {
  list: () => requestJson<ReportListResponse>("/reports", { auth: true }),
  downloadPdf: (incidentId: string) => requestBlob(`/reports/${incidentId}/pdf`),
  downloadWorkspacePdf: () => requestBlob("/reports/workspace/pdf"),
};

export const notificationsApi = {
  list: (unreadOnly = false) =>
    requestJson<NotificationListResponse>(`/notifications?unread_only=${unreadOnly}`, {
      auth: true,
    }),
  markRead: (notificationId: string) =>
    requestJson(`/notifications/${notificationId}/read`, {
      method: "PATCH",
      auth: true,
    }),
  markAllRead: () =>
    requestJson<{ message: string }>("/notifications/read-all", {
      method: "POST",
      auth: true,
    }),
  dismiss: (notificationId: string) =>
    requestJson<{ message: string }>(`/notifications/${notificationId}`, {
      method: "DELETE",
      auth: true,
    }),
};

export const assistantApi = {
  chat: (payload: {
    message: string;
    context_type: "workspace" | "url" | "file" | "email" | "login" | "incident";
    context_id?: string | null;
    history?: AssistantHistoryTurn[];
  }) =>
    requestJson<AssistantChatResponse>("/assistant/chat", {
      method: "POST",
      auth: true,
      timeoutMs: 18000,
      body: payload,
    }),
};
