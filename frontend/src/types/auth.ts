export type RoleName = "owner" | "admin" | "analyst" | "viewer";
export type AccountType = "individual" | "business";

export interface UserSummary {
  id: string;
  email: string;
  full_name: string;
  is_active: boolean;
  is_verified: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface WorkspaceSummary {
  id: string;
  name: string;
  slug: string;
  account_type: AccountType;
  posture_score: number | null;
  created_at: string;
}

export interface WorkspaceMembershipSummary {
  workspace: WorkspaceSummary;
  role: RoleName;
  joined_at: string;
}

export interface TokenBundle {
  access_token: string;
  refresh_token: string;
  token_type: "bearer";
  expires_in: number;
}

export interface AuthResponse {
  user: UserSummary;
  active_workspace: WorkspaceSummary;
  active_role: RoleName;
  workspaces: WorkspaceMembershipSummary[];
  tokens: TokenBundle;
}

export interface UserMeResponse {
  user: UserSummary;
  active_workspace: WorkspaceSummary;
  active_role: RoleName;
  workspaces: WorkspaceMembershipSummary[];
}

export interface SessionItem {
  id: string;
  ip_address: string | null;
  user_agent: string | null;
  device_label: string | null;
  is_current: boolean;
  is_active: boolean;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
}

export interface SessionsListResponse {
  sessions: SessionItem[];
}

export interface WorkspaceMemberItem {
  id: string;
  user_id: string;
  email: string;
  full_name: string;
  role: RoleName;
  is_active: boolean;
  joined_at: string;
  last_login_at: string | null;
}

export interface IntegrationStatus {
  virustotal_configured: boolean;
  urlhaus_configured: boolean;
  llm_configured: boolean;
  redis_configured: boolean;
}

export interface RoleCapabilityItem {
  role: RoleName;
  level: number;
  summary: string;
  permissions: string[];
}

export interface WorkspaceSettingsResponse {
  workspace: WorkspaceSummary;
  current_role: RoleName;
  member_count: number;
  active_session_count: number;
  integrations: IntegrationStatus;
  rbac_roles: RoleCapabilityItem[];
}

export interface AuditLogItem {
  id: string;
  workspace_id: string | null;
  actor_user_id: string | null;
  actor_email: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  ip_address: string | null;
  user_agent: string | null;
  status: "success" | "failure" | "denied";
  details: Record<string, unknown>;
  created_at: string;
}

export interface PaginationMeta {
  page: number;
  page_size: number;
  total_items: number;
  total_pages: number;
}

export interface AuditLogListResponse {
  items: AuditLogItem[];
  pagination: PaginationMeta;
}

export type DashboardWidgetId =
  | "kpi_strip"
  | "activity_trends"
  | "engagement_distribution"
  | "verdict_launchpad"
  | "recent_activity"
  | "recent_records";

export interface DashboardWidgetPreference {
  id: DashboardWidgetId;
  label: string;
  enabled: boolean;
}

export interface UserPreferencesResponse {
  job_title: string | null;
  timezone: string;
  theme: "dark" | "light";
  default_dashboard_days: 7 | 14 | 30 | 90;
  live_telemetry_enabled: boolean;
  notify_min_severity: "info" | "warning" | "high" | "critical";
  compact_tables: boolean;
  dashboard_widgets: DashboardWidgetPreference[];
}

export interface UserPreferencesUpdateRequest {
  job_title?: string | null;
  timezone?: string;
  theme?: "dark" | "light";
  default_dashboard_days?: 7 | 14 | 30 | 90;
  live_telemetry_enabled?: boolean;
  notify_min_severity?: "info" | "warning" | "high" | "critical";
  compact_tables?: boolean;
  dashboard_widgets?: DashboardWidgetPreference[];
}
