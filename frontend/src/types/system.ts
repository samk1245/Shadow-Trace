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
