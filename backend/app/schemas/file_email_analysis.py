"""Pydantic v2 schemas for Phase 4 File Analyzer and Email Phishing Intelligence."""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas.common import PaginationMeta
from app.schemas.url_analysis import IntelVerification


class AnalysisIndicator(BaseModel):
    code: str
    label: str
    category: str
    severity: Literal["low", "medium", "high", "critical"]
    weight: int = Field(ge=0, le=100)
    evidence: str
    detail: str


class FileMetadataSummary(BaseModel):
    shannon_entropy: float
    extension_magic_mismatch: bool
    double_extension_detected: bool
    has_unicode_bidi_override: bool
    executable_format: bool
    script_indicators: list[str] = Field(default_factory=list)
    embedded_urls: list[str] = Field(default_factory=list)
    archive_entry_count: int | None = None
    archive_suspicious_entries: list[str] = Field(default_factory=list)
    archive_encrypted: bool = False
    macro_indicators: list[str] = Field(default_factory=list)
    extra: dict[str, Any] = Field(default_factory=dict)


class FileAnalysisResponse(BaseModel):
    id: uuid.UUID
    workspace_id: uuid.UUID
    original_filename: str
    sanitized_filename: str
    declared_extension: str
    detected_mime: str
    magic_type: str
    file_size_bytes: int
    sha256_hash: str
    md5_hash: str | None = None
    risk_score: int = Field(ge=0, le=100)
    classification: Literal["benign", "suspicious", "malicious"]
    metadata_summary: FileMetadataSummary
    indicators: list[AnalysisIndicator]
    intel_verification: IntelVerification
    explanation: str
    recommended_action: str
    created_at: datetime


class FileAnalysisListItem(BaseModel):
    id: uuid.UUID
    sanitized_filename: str
    declared_extension: str
    magic_type: str
    file_size_bytes: int
    sha256_hash: str
    risk_score: int
    classification: Literal["benign", "suspicious", "malicious"]
    intel_verdict: str
    created_at: datetime


class FileAnalysisListResponse(BaseModel):
    items: list[FileAnalysisListItem]
    pagination: PaginationMeta


class EmailAnalyzeRequest(BaseModel):
    raw_email: str = Field(
        min_length=10,
        max_length=512_000,
        description="Raw RFC-5322 email text (headers + body) or pasted suspicious message content.",
    )
    source_type: Literal["paste", "eml"] = "paste"


class EmailUrlFinding(BaseModel):
    url: str
    registered_domain: str
    risk_hint: Literal["benign", "suspicious", "malicious"]
    deceptive_anchor_text: str | None = None
    reasons: list[str] = Field(default_factory=list)


class EmailAnalysisResponse(BaseModel):
    id: uuid.UUID
    workspace_id: uuid.UUID
    source_type: Literal["paste", "eml"]
    sender_display_name: str | None = None
    sender_email: str | None = None
    reply_to_email: str | None = None
    return_path: str | None = None
    subject: str | None = None
    spf_status: str
    dkim_status: str
    dmarc_status: str
    extracted_urls: list[str]
    url_findings: list[EmailUrlFinding] = Field(default_factory=list)
    attachment_mentions: list[str]
    risk_score: int = Field(ge=0, le=100)
    classification: Literal["benign", "suspicious", "malicious"]
    indicators: list[AnalysisIndicator]
    explanation: str
    recommended_action: str
    created_at: datetime


class EmailAnalysisListItem(BaseModel):
    id: uuid.UUID
    source_type: str
    sender_email: str | None = None
    subject: str | None = None
    spf_status: str
    dkim_status: str
    dmarc_status: str
    risk_score: int
    classification: Literal["benign", "suspicious", "malicious"]
    created_at: datetime


class EmailAnalysisListResponse(BaseModel):
    items: list[EmailAnalysisListItem]
    pagination: PaginationMeta
