import type { PaginationMeta } from "./auth";
import type { IntelVerification, ThreatClassification } from "./urlAnalysis";

export interface AnalysisIndicator {
  code: string;
  label: string;
  category: string;
  severity: "low" | "medium" | "high" | "critical";
  weight: number;
  evidence: string;
  detail: string;
}

export interface FileMetadataSummary {
  shannon_entropy: number;
  extension_magic_mismatch: boolean;
  double_extension_detected: boolean;
  has_unicode_bidi_override: boolean;
  executable_format: boolean;
  script_indicators: string[];
  embedded_urls: string[];
  archive_entry_count: number | null;
  archive_suspicious_entries: string[];
  archive_encrypted: boolean;
  macro_indicators: string[];
  extra: Record<string, unknown>;
}

export interface FileAnalysisResponse {
  id: string;
  workspace_id: string;
  original_filename: string;
  sanitized_filename: string;
  declared_extension: string;
  detected_mime: string;
  magic_type: string;
  file_size_bytes: number;
  sha256_hash: string;
  md5_hash: string | null;
  risk_score: number;
  classification: ThreatClassification;
  metadata_summary: FileMetadataSummary;
  indicators: AnalysisIndicator[];
  intel_verification: IntelVerification;
  explanation: string;
  recommended_action: string;
  created_at: string;
}

export interface FileAnalysisListItem {
  id: string;
  sanitized_filename: string;
  declared_extension: string;
  magic_type: string;
  file_size_bytes: number;
  sha256_hash: string;
  risk_score: number;
  classification: ThreatClassification;
  intel_verdict: string;
  created_at: string;
}

export interface FileAnalysisListResponse {
  items: FileAnalysisListItem[];
  pagination: PaginationMeta;
}

export interface EmailUrlFinding {
  url: string;
  registered_domain: string;
  risk_hint: ThreatClassification;
  deceptive_anchor_text: string | null;
  reasons: string[];
}

export interface EmailAnalysisResponse {
  id: string;
  workspace_id: string;
  source_type: "paste" | "eml";
  sender_display_name: string | null;
  sender_email: string | null;
  reply_to_email: string | null;
  return_path: string | null;
  subject: string | null;
  spf_status: string;
  dkim_status: string;
  dmarc_status: string;
  extracted_urls: string[];
  url_findings: EmailUrlFinding[];
  attachment_mentions: string[];
  risk_score: number;
  classification: ThreatClassification;
  indicators: AnalysisIndicator[];
  explanation: string;
  recommended_action: string;
  created_at: string;
}

export interface EmailAnalysisListItem {
  id: string;
  source_type: string;
  sender_email: string | null;
  subject: string | null;
  spf_status: string;
  dkim_status: string;
  dmarc_status: string;
  risk_score: number;
  classification: ThreatClassification;
  created_at: string;
}

export interface EmailAnalysisListResponse {
  items: EmailAnalysisListItem[];
  pagination: PaginationMeta;
}

export interface LoginEventResult {
  id: string;
  import_batch_id: string;
  event_timestamp: string;
  username: string;
  source_ip: string;
  country_code: string | null;
  city: string | null;
  user_agent: string | null;
  status: "success" | "failed" | "mfa_challenge";
  failure_reason: string | null;
  anomaly_score: number;
  is_anomalous: boolean;
  model_version: string;
  anomaly_reasons: string[];
  created_at: string;
}

export interface LoginBatchSummary {
  import_batch_id: string;
  total_events: number;
  anomalous_events: number;
  failed_events: number;
  unique_users: number;
  unique_ips: number;
  model_version: string;
  max_anomaly_score: number;
  created_at: string;
}

export interface LoginLogAnalyzeResponse {
  batch: LoginBatchSummary;
  events: LoginEventResult[];
  explanation: string;
  recommended_action: string;
}

export interface LoginBatchListResponse {
  batches: LoginBatchSummary[];
}

export interface LoginEventListResponse {
  items: LoginEventResult[];
  pagination: PaginationMeta;
}

export interface MlModelMetrics {
  model_version: string;
  algorithm: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  roc_auc?: number;
  confusion_matrix: {
    tn: number;
    fp: number;
    fn: number;
    tp: number;
  };
  [key: string]: unknown;
}

export interface MlModelsTelemetryResponse {
  url_classifier: {
    status: "active" | "unavailable";
    feature_count: number;
    metrics: MlModelMetrics | null;
  };
  login_anomaly_detector: {
    status: "active" | "unavailable";
    metrics: MlModelMetrics | null;
  };
}
