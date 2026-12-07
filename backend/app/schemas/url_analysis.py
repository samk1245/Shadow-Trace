"""Pydantic v2 request and response schemas for Phase 3 URL Threat Analyzer."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.common import PaginationMeta


class UrlAnalyzeRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)
    inspect_network: bool = Field(
        default=True,
        description="When true, performs SSRF-guarded redirect inspection, RDAP age lookup, and configured external intel checks.",
    )


class UrlIndicator(BaseModel):
    code: str
    label: str
    category: Literal["lexical", "network", "domain_age", "ssrf", "external_intel"]
    severity: Literal["low", "medium", "high", "critical"]
    weight: int = Field(ge=0, le=100)
    evidence: str
    detail: str


class RedirectHop(BaseModel):
    step: int = Field(ge=1)
    url: str
    status_code: int | None = None
    location: str | None = None
    blocked_reason: str | None = None


class IntelProviderStatus(BaseModel):
    provider: str
    status: Literal["ok", "not_configured", "unavailable", "error"]
    verdict: Literal["clean", "suspicious", "malicious", "unavailable"] = "unavailable"
    detections: int = Field(default=0, ge=0)
    total_engines: int = Field(default=0, ge=0)
    detail: str | None = None


class IntelVerification(BaseModel):
    verdict: Literal["clean", "suspicious", "malicious", "unavailable"]
    confirmed_malicious: bool = False
    detections: int = Field(default=0, ge=0)
    summary: str
    providers: list[IntelProviderStatus] = Field(default_factory=list)


class MlPredictionSummary(BaseModel):
    status: Literal["pending_phase_6", "active"] = "pending_phase_6"
    probability: float | None = Field(default=None, ge=0.0, le=1.0)
    model_version: str | None = None
    summary: str


class UrlLexicalFeatures(BaseModel):
    url_length: int
    host_length: int
    path_length: int
    query_length: int
    subdomain_count: int
    hyphen_count: int
    digit_count: int
    special_char_count: int
    domain_entropy: float
    path_entropy: float
    has_https: bool
    has_ip_literal: bool
    has_punycode: bool
    has_userinfo: bool
    has_non_standard_port: bool
    is_shortener: bool
    has_suspicious_tld: bool
    has_executable_extension: bool
    phishing_keyword_hits: list[str]
    brand_impersonation_hits: list[str]


class UrlAnalysisResponse(BaseModel):
    id: uuid.UUID
    workspace_id: uuid.UUID
    submitted_url: str
    normalized_url: str
    registered_domain: str
    risk_score: int = Field(ge=0, le=100)
    classification: Literal["benign", "suspicious", "malicious"]
    has_https: bool
    is_shortener: bool
    domain_age_days: int | None = None
    domain_registrar: str | None = None
    rdap_status: Literal["ok", "unavailable", "skipped"] = "unavailable"
    network_status: Literal["ok", "blocked_ssrf", "unreachable", "skipped"] = "skipped"
    lexical_features: UrlLexicalFeatures
    indicators: list[UrlIndicator]
    redirect_chain: list[RedirectHop]
    ml_prediction: MlPredictionSummary
    intel_verification: IntelVerification
    explanation: str
    recommended_action: str
    created_at: datetime


class UrlAnalysisListItem(BaseModel):
    id: uuid.UUID
    submitted_url: str
    normalized_url: str
    registered_domain: str
    risk_score: int
    classification: Literal["benign", "suspicious", "malicious"]
    intel_verdict: str
    has_https: bool
    is_shortener: bool
    domain_age_days: int | None
    created_at: datetime


class UrlAnalysisListResponse(BaseModel):
    items: list[UrlAnalysisListItem]
    pagination: PaginationMeta


class UrlBatchAnalyzeRequest(BaseModel):
    urls: list[str] = Field(min_length=1, max_length=20)
    inspect_network: bool = Field(
        default=False,
        description="When true, runs SSRF-guarded redirect probes, RDAP age, and external intel per URL.",
    )


class UrlBatchItemError(BaseModel):
    submitted_url: str
    error: str


class UrlBatchAnalyzeResponse(BaseModel):
    total_submitted: int
    analyzed_count: int
    benign_count: int
    suspicious_count: int
    malicious_count: int
    results: list[UrlAnalysisResponse]
    errors: list[UrlBatchItemError] = Field(default_factory=list)
