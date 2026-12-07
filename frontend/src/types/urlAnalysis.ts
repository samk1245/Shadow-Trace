import type { PaginationMeta } from "./auth";

export type ThreatClassification = "benign" | "suspicious" | "malicious";
export type IntelVerdict = "clean" | "suspicious" | "malicious" | "unavailable";

export interface UrlIndicator {
  code: string;
  label: string;
  category: "lexical" | "network" | "domain_age" | "ssrf" | "external_intel";
  severity: "low" | "medium" | "high" | "critical";
  weight: number;
  evidence: string;
  detail: string;
}

export interface RedirectHop {
  step: number;
  url: string;
  status_code: number | null;
  location: string | null;
  blocked_reason: string | null;
}

export interface IntelProviderStatus {
  provider: string;
  status: "ok" | "not_configured" | "unavailable" | "error";
  verdict: IntelVerdict;
  detections: number;
  total_engines: number;
  detail: string | null;
}

export interface IntelVerification {
  verdict: IntelVerdict;
  confirmed_malicious: boolean;
  detections: number;
  summary: string;
  providers: IntelProviderStatus[];
}

export interface MlPredictionSummary {
  status: "pending_phase_6" | "active";
  probability: number | null;
  model_version: string | null;
  summary: string;
}

export interface UrlLexicalFeatures {
  url_length: number;
  host_length: number;
  path_length: number;
  query_length: number;
  subdomain_count: number;
  hyphen_count: number;
  digit_count: number;
  special_char_count: number;
  domain_entropy: number;
  path_entropy: number;
  has_https: boolean;
  has_ip_literal: boolean;
  has_punycode: boolean;
  has_userinfo: boolean;
  has_non_standard_port: boolean;
  is_shortener: boolean;
  has_suspicious_tld: boolean;
  has_executable_extension: boolean;
  phishing_keyword_hits: string[];
  brand_impersonation_hits: string[];
}

export interface UrlAnalysisResponse {
  id: string;
  workspace_id: string;
  submitted_url: string;
  normalized_url: string;
  registered_domain: string;
  risk_score: number;
  classification: ThreatClassification;
  has_https: boolean;
  is_shortener: boolean;
  domain_age_days: number | null;
  domain_registrar: string | null;
  rdap_status: "ok" | "unavailable" | "skipped";
  network_status: "ok" | "blocked_ssrf" | "unreachable" | "skipped";
  lexical_features: UrlLexicalFeatures;
  indicators: UrlIndicator[];
  redirect_chain: RedirectHop[];
  ml_prediction: MlPredictionSummary;
  intel_verification: IntelVerification;
  explanation: string;
  recommended_action: string;
  created_at: string;
}

export interface UrlAnalysisListItem {
  id: string;
  submitted_url: string;
  normalized_url: string;
  registered_domain: string;
  risk_score: number;
  classification: ThreatClassification;
  intel_verdict: string;
  has_https: boolean;
  is_shortener: boolean;
  domain_age_days: number | null;
  created_at: string;
}

export interface UrlAnalysisListResponse {
  items: UrlAnalysisListItem[];
  pagination: PaginationMeta;
}

export interface UrlBatchItemError {
  submitted_url: string;
  error: string;
}

export interface UrlBatchAnalyzeResponse {
  total_submitted: number;
  analyzed_count: number;
  benign_count: number;
  suspicious_count: number;
  malicious_count: number;
  results: UrlAnalysisResponse[];
  errors: UrlBatchItemError[];
}
