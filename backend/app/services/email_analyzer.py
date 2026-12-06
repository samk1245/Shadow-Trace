"""Static email phishing analyzer: RFC-5322/EML parsing, SPF/DKIM/DMARC, spoofing & link inspection."""

import email
import email.policy
import re
import uuid
from email.utils import parseaddr
from html.parser import HTMLParser
from typing import Literal

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import BadRequestError
from app.models.analyses import EmailAnalysis
from app.schemas.file_email_analysis import (
    AnalysisIndicator,
    EmailAnalysisResponse,
    EmailAnalyzeRequest,
    EmailUrlFinding,
)
from app.services.audit import record_audit_event
from app.services.auth_service import ensure_utc
from app.services.correlation import correlate_workspace_threats
from app.services.ioc_utils import classify_risk_score, severity_from_score, upsert_threat_indicator
from app.services.url_features import PROTECTED_BRANDS, extract_registered_domain, normalize_and_parse_url

_URL_RE = re.compile(r"https?://[^\s<>\"'()\[\]]{4,350}", re.IGNORECASE)
_ATTACHMENT_MENTION_RE = re.compile(
    r"\b([A-Za-z0-9._-]{2,80}\.(?:exe|scr|bat|cmd|ps1|vbs|js|hta|iso|img|zip|rar|7z|xlsm|docm|pptm|pdf|html|htm|lnk))\b",
    re.IGNORECASE,
)
_DANGEROUS_ATTACHMENT_EXTS = {
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".hta",
    ".iso",
    ".img",
    ".lnk",
    ".xlsm",
    ".docm",
    ".pptm",
    ".html",
    ".htm",
}
_FREE_WEBMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "mail.ru",
    "yandex.com",
}
_URGENCY_PATTERNS = [
    ("account_suspension", re.compile(r"\b(suspend(ed)?|deactivat(e|ed)|locked|terminated|unauthorized access|security alert)\b", re.I)),
    ("credential_harvesting", re.compile(r"\b(verify your (account|identity)|confirm (your )?(password|login)|reset password immediately|re-?authenticate)\b", re.I)),
    ("payment_bec_lure", re.compile(r"\b(wire transfer|urgent payment|updated bank|invoice attached|gift card|overdue invoice|payroll update)\b", re.I)),
    ("artificial_urgency", re.compile(r"\b(within 24 hours|immediate action required|act now|final warning|expires today)\b", re.I)),
]


class _SafeHtmlEmailInspector(HTMLParser):
    """Non-executing HTML parser extracting visible text and <a href> anchor pairs."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._current_href: str | None = None
        self._current_anchor_text: list[str] = []
        self.text_chunks: list[str] = []
        self.anchors: list[tuple[str, str]] = []
        self.has_hidden_form_or_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        if lower in {"script", "style"}:
            self._skip_depth += 1
            if lower == "script":
                self.has_hidden_form_or_script = True
        elif lower == "form":
            self.has_hidden_form_or_script = True
        elif lower == "a":
            attr_map = {k.lower(): (v or "") for k, v in attrs}
            href = attr_map.get("href", "").strip()
            if href:
                self._current_href = href
                self._current_anchor_text = []

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower in {"script", "style"} and self._skip_depth > 0:
            self._skip_depth -= 1
        elif lower == "a" and self._current_href is not None:
            anchor_label = " ".join("".join(self._current_anchor_text).split())
            self.anchors.append((self._current_href, anchor_label))
            self._current_href = None
            self._current_anchor_text = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        self.text_chunks.append(data)
        if self._current_href is not None:
            self._current_anchor_text.append(data)


def _extract_email_domain(addr: str | None) -> str | None:
    if not addr or "@" not in addr:
        return None
    domain = addr.rsplit("@", 1)[1].strip().lower().strip(">")
    return domain or None


def _parse_auth_header_status(auth_headers: list[str], received_spf: list[str]) -> tuple[str, str, str]:
    joined_auth = "\n".join(auth_headers).lower()
    joined_spf = "\n".join(received_spf).lower()

    def _find_protocol(proto: str, fallback_text: str = "") -> str:
        match = re.search(rf"\b{proto}=(pass|fail|softfail|neutral|none|temperror|permerror)\b", joined_auth)
        if match:
            return match.group(1)
        if fallback_text:
            fb = re.search(r"\b(pass|fail|softfail|neutral|none|temperror|permerror)\b", fallback_text)
            if fb:
                return fb.group(1)
        return "unknown"

    spf = _find_protocol("spf", joined_spf)
    dkim = _find_protocol("dkim")
    dmarc = _find_protocol("dmarc")
    return spf, dkim, dmarc


def _inspect_embedded_url(href: str, anchor_text: str | None = None) -> EmailUrlFinding | None:
    try:
        ctx = normalize_and_parse_url(href)
    except BadRequestError:
        return None

    reasons: list[str] = []
    if not ctx.features.has_https:
        reasons.append("Unencrypted HTTP link")
    if ctx.features.has_ip_literal:
        reasons.append("Direct IP address host")
    if ctx.features.has_punycode:
        reasons.append("Punycode IDN domain")
    if ctx.features.has_userinfo:
        reasons.append("Embedded '@' userinfo authority")
    if ctx.features.has_suspicious_tld:
        reasons.append(f"High-risk TLD (.{ctx.tld})")
    if ctx.features.brand_impersonation_hits:
        reasons.append(f"Brand impersonation: {', '.join(ctx.features.brand_impersonation_hits)}")
    if ctx.features.phishing_keyword_hits:
        reasons.append(f"Phishing keywords: {', '.join(ctx.features.phishing_keyword_hits[:3])}")
    if ctx.features.is_shortener:
        reasons.append("URL shortener obfuscating final destination")

    deceptive_text: str | None = None
    if anchor_text:
        embedded_text_urls = _URL_RE.findall(anchor_text)
        for text_url in embedded_text_urls:
            try:
                text_ctx = normalize_and_parse_url(text_url)
            except BadRequestError:
                continue
            if text_ctx.registered_domain != ctx.registered_domain:
                deceptive_text = anchor_text[:120]
                reasons.append(
                    f"Deceptive link text displays '{text_ctx.registered_domain}' but points to '{ctx.registered_domain}'"
                )
                break

    if len(reasons) >= 2 or deceptive_text or ctx.features.brand_impersonation_hits or ctx.features.has_ip_literal:
        hint: Literal["benign", "suspicious", "malicious"] = (
            "malicious" if (deceptive_text or len(reasons) >= 3) else "suspicious"
        )
    elif reasons:
        hint = "suspicious"
    else:
        hint = "benign"

    return EmailUrlFinding(
        url=ctx.normalized_url,
        registered_domain=ctx.registered_domain,
        risk_hint=hint,
        deceptive_anchor_text=deceptive_text,
        reasons=reasons,
    )


def email_record_to_response(
    record: EmailAnalysis,
    *,
    url_findings: list[EmailUrlFinding] | None = None,
) -> EmailAnalysisResponse:
    """Map EmailAnalysis ORM entity into API response payload."""
    indicators = [AnalysisIndicator.model_validate(item) for item in (record.indicators or [])]
    if url_findings is None:
        findings = []
        for raw_url in record.extracted_urls or []:
            parsed = _inspect_embedded_url(raw_url)
            if parsed is not None:
                findings.append(parsed)
    else:
        findings = url_findings

    return EmailAnalysisResponse(
        id=record.id,
        workspace_id=record.workspace_id,
        source_type=record.source_type,  # type: ignore[arg-type]
        sender_display_name=record.sender_display_name,
        sender_email=record.sender_email,
        reply_to_email=record.reply_to_email,
        return_path=record.return_path,
        subject=record.subject,
        spf_status=record.spf_status,
        dkim_status=record.dkim_status,
        dmarc_status=record.dmarc_status,
        extracted_urls=list(record.extracted_urls or []),
        url_findings=findings,
        attachment_mentions=list(record.attachment_mentions or []),
        risk_score=record.risk_score,
        classification=record.classification,  # type: ignore[arg-type]
        indicators=indicators,
        explanation=record.explanation,
        recommended_action=record.recommended_action,
        created_at=ensure_utc(record.created_at),
    )


async def analyze_and_persist_email(
    db: AsyncSession,
    *,
    payload: EmailAnalyzeRequest,
    workspace_id: uuid.UUID,
    user_id: uuid.UUID,
    request: Request | None = None,
) -> EmailAnalysisResponse:
    """Parse raw email or .eml safely, score phishing & auth signals, persist & audit."""
    raw_text = payload.raw_email.strip()
    if not raw_text:
        raise BadRequestError("Email content cannot be empty.")

    msg = email.message_from_string(raw_text, policy=email.policy.default)

    raw_from = str(msg.get("From", "") or "")
    sender_display, sender_addr = parseaddr(raw_from)
    sender_display_name = sender_display.strip() or None
    sender_email = sender_addr.strip().lower() or None

    _, reply_to_addr = parseaddr(str(msg.get("Reply-To", "") or ""))
    reply_to_email = reply_to_addr.strip().lower() or None

    _, return_path_addr = parseaddr(str(msg.get("Return-Path", "") or ""))
    return_path = return_path_addr.strip().lower() or None

    subject_raw = str(msg.get("Subject", "") or "").strip()
    subject = subject_raw[:500] if subject_raw else None

    auth_headers = [str(v) for v in (msg.get_all("Authentication-Results") or [])]
    received_spf = [str(v) for v in (msg.get_all("Received-SPF") or [])]
    spf_status, dkim_status, dmarc_status = _parse_auth_header_status(auth_headers, received_spf)

    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = str(part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            if filename:
                attachments.append(str(filename).strip()[:120])
            if disp == "attachment":
                continue
            ctype = part.get_content_type()
            try:
                content = part.get_content()
            except Exception:
                raw_payload = part.get_payload(decode=True)
                content = raw_payload.decode("utf-8", errors="ignore") if isinstance(raw_payload, bytes) else ""
            if isinstance(content, str):
                if ctype == "text/html":
                    html_parts.append(content)
                else:
                    plain_parts.append(content)
    else:
        try:
            body_content = msg.get_content()
        except Exception:
            raw_payload = msg.get_payload(decode=True)
            body_content = raw_payload.decode("utf-8", errors="ignore") if isinstance(raw_payload, bytes) else raw_text
        if isinstance(body_content, str):
            if msg.get_content_type() == "text/html":
                html_parts.append(body_content)
            else:
                plain_parts.append(body_content)
        # If user pasted plain text without RFC headers, ensure entire text is inspected as body
        if not sender_email and not subject:
            plain_parts.append(raw_text)

    html_inspector = _SafeHtmlEmailInspector()
    for html_chunk in html_parts:
        html_inspector.feed(html_chunk)
    html_inspector.close()

    body_text = "\n".join([*plain_parts, *html_inspector.text_chunks]).strip()
    if not body_text:
        body_text = raw_text

    # Extract URLs from anchors and plain text
    findings_by_url: dict[str, EmailUrlFinding] = {}
    for href, anchor_text in html_inspector.anchors:
        if href.lower().startswith(("http://", "https://")):
            finding = _inspect_embedded_url(href, anchor_text=anchor_text)
            if finding and finding.url not in findings_by_url:
                findings_by_url[finding.url] = finding

    for raw_url in _URL_RE.findall(body_text):
        cleaned = raw_url.rstrip(".,;)]}\"'")
        finding = _inspect_embedded_url(cleaned)
        if finding and finding.url not in findings_by_url:
            findings_by_url[finding.url] = finding
        if len(findings_by_url) >= 50:
            break

    url_findings = list(findings_by_url.values())
    extracted_urls = [item.url for item in url_findings]

    for match in _ATTACHMENT_MENTION_RE.findall(f"{subject or ''} {body_text}"):
        if match not in attachments:
            attachments.append(match[:120])
    attachments = attachments[:25]

    indicators: list[AnalysisIndicator] = []
    sender_domain = _extract_email_domain(sender_email)
    reply_to_domain = _extract_email_domain(reply_to_email)
    return_path_domain = _extract_email_domain(return_path)

    # 1. Authentication protocol checks
    for proto_name, status_val in (("SPF", spf_status), ("DKIM", dkim_status), ("DMARC", dmarc_status)):
        if status_val in {"fail", "softfail"}:
            indicators.append(
                AnalysisIndicator(
                    code=f"{proto_name.lower()}_failed",
                    label=f"{proto_name} Authentication Failed ({status_val})",
                    category="authentication",
                    severity="high" if status_val == "fail" else "medium",
                    weight=24 if status_val == "fail" else 14,
                    evidence=f"{proto_name}={status_val}",
                    detail=f"The sending server failed {proto_name} domain verification, indicating potential spoofing.",
                )
            )

    # 2. Header mismatch checks
    if sender_domain and reply_to_domain:
        sender_reg, _, _ = extract_registered_domain(sender_domain)
        reply_reg, _, _ = extract_registered_domain(reply_to_domain)
        if sender_reg != reply_reg:
            indicators.append(
                AnalysisIndicator(
                    code="reply_to_mismatch",
                    label="From vs Reply-To Domain Mismatch",
                    category="spoofing",
                    severity="high",
                    weight=25,
                    evidence=f"From={sender_domain}, Reply-To={reply_to_domain}",
                    detail="Replies are routed to a different domain than the displayed sender address.",
                )
            )

    if sender_domain and return_path_domain:
        sender_reg, _, _ = extract_registered_domain(sender_domain)
        rp_reg, _, _ = extract_registered_domain(return_path_domain)
        if sender_reg != rp_reg:
            indicators.append(
                AnalysisIndicator(
                    code="return_path_mismatch",
                    label="From vs Return-Path Mismatch",
                    category="spoofing",
                    severity="medium",
                    weight=16,
                    evidence=f"From={sender_domain}, Return-Path={return_path_domain}",
                    detail="Envelope bounce address differs from the visible From domain.",
                )
            )

    # 3. Display-name brand spoofing
    if sender_display_name and sender_domain:
        lower_display = sender_display_name.lower()
        sender_reg, _, _ = extract_registered_domain(sender_domain)
        spoofed_brands = [
            brand
            for brand, official_domains in PROTECTED_BRANDS.items()
            if brand in lower_display and sender_reg not in official_domains
        ]
        if spoofed_brands or ("@" in sender_display_name and sender_domain in _FREE_WEBMAIL_DOMAINS):
            indicators.append(
                AnalysisIndicator(
                    code="display_name_spoofing",
                    label="Sender Display-Name Spoofing",
                    category="spoofing",
                    severity="high",
                    weight=28,
                    evidence=f"'{sender_display_name}' <{sender_email}>",
                    detail="Display name impersonates a trusted brand or address while the actual sender domain is unrelated.",
                )
            )

    # 4. Deceptive / risky URLs
    deceptive_links = [f for f in url_findings if f.deceptive_anchor_text]
    malicious_links = [f for f in url_findings if f.risk_hint == "malicious"]
    suspicious_links = [f for f in url_findings if f.risk_hint == "suspicious"]

    if deceptive_links:
        indicators.append(
            AnalysisIndicator(
                code="deceptive_anchor_links",
                label="Deceptive Hyperlink Text vs Destination",
                category="links",
                severity="critical",
                weight=35,
                evidence=deceptive_links[0].url[:120],
                detail="HTML email displays one domain in the visible link text while directing clicks to a different host.",
            )
        )
    elif malicious_links or suspicious_links:
        high_links = malicious_links or suspicious_links
        indicators.append(
            AnalysisIndicator(
                code="suspicious_embedded_links",
                label="Suspicious Embedded URLs Detected",
                category="links",
                severity="high" if malicious_links else "medium",
                weight=24 if malicious_links else 14,
                evidence=f"{len(high_links)} flagged link(s): {high_links[0].registered_domain}",
                detail="; ".join(high_links[0].reasons[:3]) or "Links contain phishing indicators.",
            )
        )

    # 5. Dangerous attachments
    risky_attachments = [
        att
        for att in attachments
        if any(att.lower().endswith(ext) for ext in _DANGEROUS_ATTACHMENT_EXTS)
    ]
    if risky_attachments:
        indicators.append(
            AnalysisIndicator(
                code="dangerous_attachment_types",
                label="High-Risk Attachment Filename(s)",
                category="attachments",
                severity="high",
                weight=24,
                evidence=", ".join(risky_attachments[:5]),
                detail="References executable, script, macro-enabled, disk image, or HTML credential-form attachment.",
            )
        )

    # 6. Social engineering / BEC lures
    combined_content = f"{subject or ''}\n{body_text}"
    cue_hits: list[str] = []
    for cue_label, pattern in _URGENCY_PATTERNS:
        if pattern.search(combined_content):
            cue_hits.append(cue_label)
    if cue_hits:
        indicators.append(
            AnalysisIndicator(
                code="social_engineering_cues",
                label="Urgency / BEC / Credential Lure Language",
                category="content",
                severity="medium" if len(cue_hits) == 1 else "high",
                weight=min(26, 10 + len(cue_hits) * 6),
                evidence=", ".join(cue_hits),
                detail="Message uses urgency, suspension threats, credential verification, or payment diversion language.",
            )
        )

    if html_inspector.has_hidden_form_or_script:
        indicators.append(
            AnalysisIndicator(
                code="html_script_or_form",
                label="Embedded HTML Script or Form Element",
                category="content",
                severity="medium",
                weight=14,
                evidence="<script> or <form> tag inside email HTML",
                detail="Active scripts or inline HTML login forms inside email bodies are frequently used for phishing.",
            )
        )

    risk_score = min(100, sum(ind.weight for ind in indicators))
    classification = classify_risk_score(risk_score)

    if not indicators:
        explanation = (
            f"Inspected email from '{sender_email or 'unknown'}' (SPF={spf_status}, DKIM={dkim_status}, "
            f"DMARC={dmarc_status}). No spoofing, deceptive URLs, risky attachments, or phishing lures "
            f"were detected (risk {risk_score}/100)."
        )
        recommended_action = (
            "No phishing indicators triggered. Continue normal caution if the sender requests sensitive actions."
        )
    else:
        top_labels = ", ".join(ind.label for ind in indicators[:4])
        explanation = (
            f"Email scored {risk_score}/100 ({classification}) with {len(indicators)} indicator(s): "
            f"{top_labels}. Auth headers: SPF={spf_status}, DKIM={dkim_status}, DMARC={dmarc_status}."
        )
        if classification == "malicious":
            recommended_action = (
                "Do not click any links, open attachments, or reply. Quarantine this message, block the "
                "sender domain, and notify affected users to reset passwords if anyone interacted."
            )
        elif classification == "suspicious":
            recommended_action = (
                "Verify the sender independently via a known phone number or official website before taking "
                "action, especially for account updates or payment requests."
            )
        else:
            recommended_action = (
                "Minor heuristic signals observed. Confirm sender identity before clicking links."
            )

    record = EmailAnalysis(
        workspace_id=workspace_id,
        user_id=user_id,
        source_type=payload.source_type,
        sender_display_name=sender_display_name[:255] if sender_display_name else None,
        sender_email=sender_email[:320] if sender_email else None,
        reply_to_email=reply_to_email[:320] if reply_to_email else None,
        return_path=return_path[:320] if return_path else None,
        subject=subject,
        spf_status=spf_status,
        dkim_status=dkim_status,
        dmarc_status=dmarc_status,
        extracted_urls=extracted_urls,
        attachment_mentions=attachments,
        risk_score=risk_score,
        classification=classification,
        indicators=[ind.model_dump(mode="json") for ind in indicators],
        explanation=explanation,
        recommended_action=recommended_action,
    )
    db.add(record)
    await db.flush()

    if classification != "benign":
        if sender_email:
            await upsert_threat_indicator(
                db,
                workspace_id=workspace_id,
                user_id=user_id,
                ioc_type="email",
                ioc_value=sender_email,
                category="phishing_sender",
                severity=severity_from_score(risk_score, classification),
                confidence=risk_score / 100.0,
                source="static_heuristic",
                is_confirmed_malicious=False,
                tags=["email-intelligence", classification],
                notes=f"Subject: {subject or 'N/A'}",
            )
        for url_finding in url_findings:
            if url_finding.risk_hint in {"malicious", "suspicious"}:
                await upsert_threat_indicator(
                    db,
                    workspace_id=workspace_id,
                    user_id=user_id,
                    ioc_type="url",
                    ioc_value=url_finding.url,
                    category="email_embedded_url",
                    severity="high" if url_finding.risk_hint == "malicious" else "medium",
                    confidence=0.8 if url_finding.risk_hint == "malicious" else 0.55,
                    source="static_heuristic",
                    is_confirmed_malicious=False,
                    tags=["email-intelligence", "embedded-url", url_finding.risk_hint],
                )

    await correlate_workspace_threats(db, workspace_id=workspace_id, actor_user_id=user_id)
    await record_audit_event(
        db,
        action="analysis.email",
        resource_type="email_analysis",
        resource_id=str(record.id),
        workspace_id=workspace_id,
        actor_user_id=user_id,
        status="success",
        request=request,
        details={
            "source_type": payload.source_type,
            "sender_email": sender_email,
            "spf_status": spf_status,
            "dkim_status": dkim_status,
            "dmarc_status": dmarc_status,
            "classification": classification,
            "risk_score": risk_score,
        },
    )
    await db.commit()
    await db.refresh(record)
    return email_record_to_response(record, url_findings=url_findings)
