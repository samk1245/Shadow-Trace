import type { PaginationMeta } from "./auth";
import type { MlModelsTelemetryResponse } from "./analyses";

export type IocType = "url" | "domain" | "ip" | "sha256" | "email";
export type SeverityLevel = "low" | "medium" | "high" | "critical";
export type IocSource = "ml_prediction" | "static_heuristic" | "external_intel" | "manual_ioc";
export type IncidentStatus = "open" | "investigating" | "mitigated" | "closed";

export interface ThreatIndicatorItem {
  id: string;
  workspace_id: string;
  ioc_type: IocType;
  ioc_value: string;
  category: string;
  severity: SeverityLevel;
  confidence: number;
  source: IocSource;
  is_confirmed_malicious: boolean;
  tags: string[];
  notes: string | null;
  first_seen_at: string;
  last_seen_at: string;
}

export interface ThreatIndicatorListResponse {
  items: ThreatIndicatorItem[];
  pagination: PaginationMeta;
}

export interface ThreatGraphNode {
  id: string;
  label: string;
  node_type: "workspace" | "incident" | "ioc" | "module";
  subtype: string;
  severity: SeverityLevel | "info";
  risk_score: number | null;
}

export interface ThreatGraphEdge {
  source: string;
  target: string;
  relation: string;
}

export interface ThreatGraphResponse {
  nodes: ThreatGraphNode[];
  edges: ThreatGraphEdge[];
}

export interface CorrelationRunResponse {
  incidents_created: number;
  incidents_updated: number;
  links_created: number;
  notifications_created: number;
  posture_score: number;
}

export interface DashboardModuleCounts {
  url_scans: number;
  file_scans: number;
  email_scans: number;
  login_events: number;
  anomalous_logins: number;
  total_iocs: number;
  confirmed_malicious_iocs: number;
  open_incidents: number;
  unread_notifications: number;
}

export interface ClassificationBreakdown {
  benign: number;
  suspicious: number;
  malicious: number;
}

export interface SeverityBreakdown {
  low: number;
  medium: number;
  high: number;
  critical: number;
}

export interface ActivityTrendPoint {
  date: string;
  url: number;
  file: number;
  email: number;
  login_anomalies: number;
}

export interface DashboardIncidentPreview {
  id: string;
  title: string;
  severity: SeverityLevel;
  status: IncidentStatus;
  risk_score: number;
  created_at: string;
}

export interface OperatorActivityItem {
  user_id: string;
  full_name: string;
  email: string;
  scan_count: number;
}

export interface EngagementMetrics {
  total_scans_in_window: number;
  previous_window_scans: number;
  activity_delta_pct: number;
  active_operators_in_window: number;
  total_workspace_members: number;
  avg_risk_score: number;
  flagged_verdict_rate_pct: number;
  resolution_rate_pct: number;
  scans_per_operator: OperatorActivityItem[];
}

export interface EventDistributionItem {
  category: string;
  label: string;
  count: number;
}

export interface DashboardOverviewResponse {
  workspace_id: string;
  window_start?: string | null;
  window_end?: string | null;
  posture_score: number;
  posture_grade: "Strong" | "Guarded" | "Elevated" | "Critical";
  posture_factors: string[];
  module_counts: DashboardModuleCounts;
  classification_totals: ClassificationBreakdown;
  severity_distribution: SeverityBreakdown;
  activity_trend: ActivityTrendPoint[];
  event_distribution?: EventDistributionItem[];
  engagement_metrics?: EngagementMetrics;
  recent_incidents: DashboardIncidentPreview[];
  recent_iocs: ThreatIndicatorItem[];
  ml_models: MlModelsTelemetryResponse;
}

export interface IncidentLinkedIoc {
  indicator_id: string;
  ioc_type: string;
  ioc_value: string;
  severity: string;
  is_confirmed_malicious: boolean;
  link_reason: string;
}

export interface SecurityIncidentItem {
  id: string;
  workspace_id: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  status: IncidentStatus;
  correlation_key: string | null;
  risk_score: number;
  linked_ioc_count: number;
  recommendations: string[];
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
}

export interface SecurityIncidentDetail extends SecurityIncidentItem {
  evidence: Record<string, unknown> | unknown[];
  linked_iocs: IncidentLinkedIoc[];
}

export interface IncidentListResponse {
  items: SecurityIncidentItem[];
  pagination: PaginationMeta;
}

export interface ReportSummaryItem {
  incident_id: string;
  title: string;
  severity: SeverityLevel;
  status: IncidentStatus;
  risk_score: number;
  linked_ioc_count: number;
  pdf_download_path: string;
  created_at: string;
  updated_at: string;
}

export interface ReportListResponse {
  reports: ReportSummaryItem[];
}

export interface NotificationItem {
  id: string;
  workspace_id: string;
  incident_id: string | null;
  title: string;
  message: string;
  severity: "info" | "warning" | "high" | "critical";
  category: string;
  is_read: boolean;
  read_at: string | null;
  created_at: string;
}

export interface NotificationListResponse {
  items: NotificationItem[];
  unread_count: number;
}

export interface AssistantHistoryTurn {
  role: "user" | "assistant";
  content: string;
}

export interface AssistantCitation {
  record_type: string;
  record_id: string;
  label: string;
  detail: string;
}

export interface AssistantChatResponse {
  reply: string;
  mode: "llm" | "deterministic_fallback";
  model: string;
  grounded_context_type: string;
  grounded_context_id: string | null;
  citations: AssistantCitation[];
  recommended_steps: string[];
  created_at: string;
}

export interface ThreatLookupMatch {
  module: "ioc" | "incident" | "url" | "file" | "email" | "login";
  record_id: string;
  title: string;
  subtitle: string;
  severity_or_verdict: string;
  timestamp: string;
}

export interface ThreatLookupResponse {
  query: string;
  total_matches: number;
  matches_by_module: Record<string, number>;
  matches: ThreatLookupMatch[];
}

export interface ThreatBulkImportResponse {
  imported_count: number;
  skipped_count: number;
  skipped_values: string[];
  indicators: ThreatIndicatorItem[];
}

export interface AssistantGroundingTarget {
  contextType: "workspace" | "url" | "file" | "email" | "login" | "incident";
  contextId?: string;
  nonce: number;
}

export type ActivityCategory = "url" | "file" | "email" | "login" | "ioc" | "incident" | "audit";
export type RecentEntityType = "url" | "file" | "email" | "login" | "ioc" | "incident";
export type ActivityRiskLevel = "high" | "medium" | "low" | "info";

export interface ActivityEventItem {
  id: string;
  entity_type: ActivityCategory;
  entity_id: string;
  title: string;
  detail: string;
  verdict_or_severity: string;
  risk_level: ActivityRiskLevel;
  actor_email: string | null;
  timestamp: string;
}

export interface ActivityFeedResponse {
  items: ActivityEventItem[];
  counts_by_category: Record<string, number>;
  pagination: PaginationMeta;
}

export interface RecentRecordItem {
  id: string;
  entity_type: RecentEntityType;
  entity_id: string;
  title: string;
  subtitle: string;
  verdict_or_severity: string;
  accessed_at: string;
}

export interface RecentRecordListResponse {
  items: RecentRecordItem[];
}

export interface GlobalSearchMatch {
  module: ActivityCategory;
  record_id: string;
  title: string;
  subtitle: string;
  verdict_or_severity: string;
  timestamp: string;
}

export interface GlobalSearchResponse {
  query: string;
  total_matches: number;
  matches_by_module: Record<string, number>;
  matches: GlobalSearchMatch[];
}

export interface SearchHistoryItem {
  id: string;
  query: string;
  scope: string;
  result_count: number;
  created_at: string;
}

export interface SearchHistoryListResponse {
  items: SearchHistoryItem[];
}

export interface RecordFocusTarget {
  id: string;
  nonce: number;
}
