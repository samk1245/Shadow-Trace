export interface HealthResponse {
  status: "ok";
  app: string;
  version: string;
  environment: string;
  phase: string;
  timestamp: string;
}

export interface DependencyStatus {
  status: "healthy" | "unhealthy" | "not_configured";
  driver: string | null;
  detail: string | null;
}

export interface ReadinessResponse {
  status: "ready" | "degraded";
  database: DependencyStatus;
  redis: DependencyStatus;
  timestamp: string;
}

export interface ModulePhaseStatus {
  id: string;
  name: string;
  route_prefix: string;
  target_phase: number;
  status: "active" | "scaffolded" | "planned";
  summary: string;
}

export interface ArchitectureStatusResponse {
  platform: string;
  version: string;
  current_phase: number;
  phase_name: string;
  security_controls: string[];
  modules: ModulePhaseStatus[];
}

export interface RecordedApiErrorItem {
  timestamp: string;
  request_id: string | null;
  method: string;
  path: string;
  status_code: number;
  latency_ms: number;
}

export interface SystemHealthMetricsResponse {
  status: "healthy" | "degraded";
  environment: string;
  version: string;
  database: {
    status: "healthy" | "unhealthy";
    driver: string | null;
    latency_ms: number;
    detail: string | null;
  };
  redis: {
    status: "healthy" | "unhealthy" | "not_configured";
    detail: string | null;
  };
  ml_models: Record<string, unknown>;
  worker: {
    enabled: boolean;
    running: boolean;
    sweeps_completed: number;
    last_sweep_at?: string | null;
    last_error?: string | null;
  };
  telemetry: {
    started_at: string;
    uptime_seconds: number;
    total_requests: number;
    status_breakdown: {
      "2xx": number;
      "3xx": number;
      "4xx": number;
      "5xx": number;
    };
    error_rate_pct: number;
    server_error_rate_pct: number;
    latency_ms: {
      avg: number;
      p50: number;
      p95: number;
      sample_count: number;
    };
    recent_errors_accessible: boolean;
    recent_errors: RecordedApiErrorItem[];
  };
  timestamp: string;
}
