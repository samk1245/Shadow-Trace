import type {
  ArchitectureStatusResponse,
  HealthResponse,
  ReadinessResponse,
} from "../types/system";

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/+$/, "") || "/api";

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

async function requestJson<T>(path: string, timeoutMs = 6000): Promise<T> {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(`${API_BASE_URL}${path}`, {
      headers: { Accept: "application/json" },
      signal: controller.signal,
    });

    const contentType = response.headers.get("content-type") ?? "";
    const isJson = contentType.includes("application/json");
    const payload = isJson ? await response.json() : null;

    if (!response.ok) {
      const errorMessage =
        payload?.error?.message ??
        `Request to ${path} failed with HTTP ${response.status}.`;
      const errorCode = payload?.error?.code ?? "http_error";
      throw new ApiClientError(errorMessage, response.status, errorCode);
    }

    return payload as T;
  } catch (err) {
    if (err instanceof ApiClientError) {
      throw err;
    }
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

export const systemApi = {
  getHealth: () => requestJson<HealthResponse>("/health"),
  getReadiness: () => requestJson<ReadinessResponse>("/ready"),
  getArchitecture: () => requestJson<ArchitectureStatusResponse>("/system/architecture"),
};
