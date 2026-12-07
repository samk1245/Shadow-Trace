"""Grounded AI Security Assistant with external LLM adapter and deterministic rule fallback."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.models.analyses import EmailAnalysis, FileAnalysis, LoginEvent, UrlAnalysis
from app.models.auth import Workspace
from app.models.intelligence import SecurityIncident, ThreatIndicator
from app.schemas.incidents_reports import (
    AssistantChatRequest,
    AssistantChatResponse,
    AssistantCitation,
)
from app.services.audit import record_audit_event


@dataclass(slots=True)
class GroundedContextBundle:
    context_type: str
    context_id: str | None
    context_summary: str
    citations: list[AssistantCitation]
    recommended_steps: list[str]


async def _gather_grounded_context(
    db: AsyncSession,
    *,
    workspace: Workspace,
    payload: AssistantChatRequest,
) -> GroundedContextBundle:
    ws_id = workspace.id
    citations: list[AssistantCitation] = []
    recommended_steps: list[str] = []

    if payload.context_type == "url" and payload.context_id is not None:
        rec = await db.scalar(
            select(UrlAnalysis).where(
                UrlAnalysis.id == payload.context_id, UrlAnalysis.workspace_id == ws_id
            )
        )
        if rec is not None:
            citations.append(
                AssistantCitation(
                    record_type="url_analysis",
                    record_id=str(rec.id),
                    label=f"URL: {rec.registered_domain} ({rec.classification.upper()} {rec.risk_score}/100)",
                    detail=rec.explanation,
                )
            )
            recommended_steps.append(rec.recommended_action)
            summary = (
                f"Selected URL Scan [{rec.id}]: {rec.normalized_url} | Domain={rec.registered_domain} | "
                f"Risk={rec.risk_score}/100 ({rec.classification}) | ML Prob={rec.ml_probability} | "
                f"Intel Verdict={rec.intel_verdict} | Domain Age={rec.domain_age_days} days. "
                f"Explanation: {rec.explanation}"
            )
            return GroundedContextBundle("url", str(rec.id), summary, citations, recommended_steps)

    if payload.context_type == "file" and payload.context_id is not None:
        rec = await db.scalar(
            select(FileAnalysis).where(
                FileAnalysis.id == payload.context_id, FileAnalysis.workspace_id == ws_id
            )
        )
        if rec is not None:
            citations.append(
                AssistantCitation(
                    record_type="file_analysis",
                    record_id=str(rec.id),
                    label=f"File: {rec.sanitized_filename} ({rec.classification.upper()} {rec.risk_score}/100)",
                    detail=rec.explanation,
                )
            )
            recommended_steps.append(rec.recommended_action)
            summary = (
                f"Selected File Scan [{rec.id}]: {rec.sanitized_filename} | Magic={rec.magic_type} | "
                f"SHA256={rec.sha256_hash} | Risk={rec.risk_score}/100 ({rec.classification}) | "
                f"Intel={rec.intel_verdict}. Explanation: {rec.explanation}"
            )
            return GroundedContextBundle("file", str(rec.id), summary, citations, recommended_steps)

    if payload.context_type == "email" and payload.context_id is not None:
        rec = await db.scalar(
            select(EmailAnalysis).where(
                EmailAnalysis.id == payload.context_id, EmailAnalysis.workspace_id == ws_id
            )
        )
        if rec is not None:
            citations.append(
                AssistantCitation(
                    record_type="email_analysis",
                    record_id=str(rec.id),
                    label=f"Email: {rec.subject or rec.sender_email or 'Message'} ({rec.classification.upper()} {rec.risk_score}/100)",
                    detail=rec.explanation,
                )
            )
            recommended_steps.append(rec.recommended_action)
            summary = (
                f"Selected Email Scan [{rec.id}]: From={rec.sender_email} | Reply-To={rec.reply_to_email} | "
                f"SPF={rec.spf_status}, DKIM={rec.dkim_status}, DMARC={rec.dmarc_status} | "
                f"Risk={rec.risk_score}/100 ({rec.classification}). Explanation: {rec.explanation}"
            )
            return GroundedContextBundle("email", str(rec.id), summary, citations, recommended_steps)

    if payload.context_type == "incident" and payload.context_id is not None:
        inc = await db.scalar(
            select(SecurityIncident).where(
                SecurityIncident.id == payload.context_id, SecurityIncident.workspace_id == ws_id
            )
        )
        if inc is not None:
            citations.append(
                AssistantCitation(
                    record_type="security_incident",
                    record_id=str(inc.id),
                    label=f"Incident: {inc.title} ({inc.severity.upper()} · {inc.status})",
                    detail=inc.description,
                )
            )
            recommended_steps.extend(list(inc.recommendations or []))
            summary = (
                f"Selected Security Incident [{inc.id}]: {inc.title} | Severity={inc.severity} | "
                f"Status={inc.status} | Risk={inc.risk_score}/100 | Description: {inc.description}"
            )
            return GroundedContextBundle("incident", str(inc.id), summary, citations, recommended_steps)

    if payload.context_type == "login" and payload.context_id is not None:
        batch_events = (
            await db.scalars(
                select(LoginEvent)
                .where(
                    LoginEvent.workspace_id == ws_id,
                    LoginEvent.import_batch_id == payload.context_id,
                )
                .order_by(LoginEvent.anomaly_score.desc())
            )
        ).all()
        if batch_events:
            anom = [ev for ev in batch_events if ev.is_anomalous]
            failed = sum(1 for ev in batch_events if ev.status == "failed")
            unique_users = sorted({ev.username for ev in batch_events})
            anom_ips = sorted({ev.source_ip for ev in anom})
            max_score = max(float(ev.anomaly_score) for ev in batch_events)

            citations.append(
                AssistantCitation(
                    record_type="login_batch",
                    record_id=str(payload.context_id),
                    label=(
                        f"Login Batch {str(payload.context_id)[:8]} "
                        f"({len(anom)}/{len(batch_events)} anomalous)"
                    ),
                    detail=(
                        f"Users: {', '.join(unique_users[:4])} | "
                        f"Flagged IPs: {', '.join(anom_ips[:4]) or 'none'} | Peak={max_score:.2f}"
                    ),
                )
            )
            for ev in anom[:3]:
                citations.append(
                    AssistantCitation(
                        record_type="login_event",
                        record_id=str(ev.id),
                        label=f"{ev.username} @ {ev.source_ip} ({ev.anomaly_score:.2f})",
                        detail="; ".join(ev.anomaly_reasons or ["Flagged by IsolationForest"]),
                    )
                )

            if anom:
                recommended_steps.extend(
                    [
                        f"Block or rate-limit flagged source IP(s): {', '.join(anom_ips[:5])}.",
                        f"Revoke active refresh sessions and enforce MFA for impacted users: {', '.join(unique_users[:4])}.",
                    ]
                )
            else:
                recommended_steps.append(
                    "No anomalous authentication clusters detected in this batch; continue monitoring baseline login cadence."
                )

            summary = (
                f"Selected Login Batch [{payload.context_id}]: {len(batch_events)} total events, "
                f"{len(anom)} anomalous, {failed} failed | Users={len(unique_users)} | "
                f"Peak Anomaly Score={max_score:.2f} | Flagged IPs={', '.join(anom_ips[:5]) or 'none'}."
            )
            return GroundedContextBundle(
                "login", str(payload.context_id), summary, citations, recommended_steps
            )

    # Workspace-wide grounding fallback
    open_incidents = (
        await db.scalars(
            select(SecurityIncident)
            .where(SecurityIncident.workspace_id == ws_id)
            .order_by(SecurityIncident.created_at.desc())
            .limit(4)
        )
    ).all()
    top_iocs = (
        await db.scalars(
            select(ThreatIndicator)
            .where(ThreatIndicator.workspace_id == ws_id)
            .order_by(ThreatIndicator.last_seen_at.desc())
            .limit(5)
        )
    ).all()
    recent_urls = (
        await db.scalars(
            select(UrlAnalysis)
            .where(UrlAnalysis.workspace_id == ws_id)
            .order_by(UrlAnalysis.created_at.desc())
            .limit(3)
        )
    ).all()
    anom_logins = (
        await db.scalars(
            select(LoginEvent)
            .where(LoginEvent.workspace_id == ws_id, LoginEvent.is_anomalous.is_(True))
            .order_by(LoginEvent.event_timestamp.desc())
            .limit(3)
        )
    ).all()

    for inc in open_incidents[:3]:
        citations.append(
            AssistantCitation(
                record_type="security_incident",
                record_id=str(inc.id),
                label=f"{inc.title} ({inc.severity.upper()} · {inc.status})",
                detail=inc.description[:200],
            )
        )
        for rec in (inc.recommendations or [])[:2]:
            if rec not in recommended_steps:
                recommended_steps.append(rec)

    for ioc in top_iocs[:3]:
        citations.append(
            AssistantCitation(
                record_type="threat_indicator",
                record_id=str(ioc.id),
                label=f"{ioc.ioc_type.upper()}: {ioc.ioc_value[:60]}",
                detail=f"Severity={ioc.severity}, Source={ioc.source}",
            )
        )

    for u in recent_urls[:2]:
        citations.append(
            AssistantCitation(
                record_type="url_analysis",
                record_id=str(u.id),
                label=f"URL {u.registered_domain} ({u.classification} {u.risk_score}/100)",
                detail=u.explanation[:160],
            )
        )

    for ev in anom_logins[:2]:
        citations.append(
            AssistantCitation(
                record_type="login_event",
                record_id=str(ev.id),
                label=f"Login Anomaly: {ev.username} from {ev.source_ip}",
                detail="; ".join(ev.anomaly_reasons or ["Flagged by IsolationForest"]),
            )
        )

    if not recommended_steps:
        recommended_steps = [
            "Monitor active Security Incidents and review any high-severity IOCs in Threat Intelligence.",
            "Enforce MFA and verify SPF/DKIM/DMARC alignment across inbound email domains.",
        ]

    summary = (
        f"Workspace '{workspace.name}' ({workspace.account_type}) | Security Posture Score: "
        f"{workspace.posture_score if workspace.posture_score is not None else 'Not computed yet'}/100 | "
        f"Recent Incidents: {len(open_incidents)} | Tracked IOCs: {len(top_iocs)} | "
        f"Anomalous Login Samples: {len(anom_logins)}."
    )
    return GroundedContextBundle("workspace", str(ws_id), summary, citations, recommended_steps)


def _deterministic_rule_response(
    question: str,
    bundle: GroundedContextBundle,
) -> str:
    """Produce a grounded, plain-English security explanation when no external LLM is active."""
    q_lower = question.lower()
    lines: list[str] = []

    lines.append(f"**Grounded Workspace Assessment ({bundle.context_type.upper()}):**")
    lines.append(bundle.context_summary)

    if any(w in q_lower for w in ("why", "score", "risk", "explain", "flagged", "what happened")):
        if bundle.citations:
            lines.append("\n**Key Evidence Signals Found:**")
            for cite in bundle.citations[:4]:
                lines.append(f"- **{cite.label}**: {cite.detail}")
        else:
            lines.append(
                "\nNo active threats or scan anomalies are currently recorded for this context."
            )

    if any(w in q_lower for w in ("spf", "dkim", "dmarc", "email", "phish")):
        lines.append(
            "\n**Email Authentication Guidance:** SPF validates authorized sending IPs, DKIM verifies cryptographic message integrity, and DMARC enforces alignment with the visible From domain. Failures paired with Reply-To mismatches or urgency cues indicate spoofing."
        )

    if any(w in q_lower for w in ("login", "brute", "travel", "account", "password", "mfa")):
        lines.append(
            "\n**Authentication Defense Playbook:** Revoke active refresh sessions in Settings, reset impacted credentials, enforce hardware/app MFA, and block repeated abusive source IPs identified by the Isolation Forest pipeline."
        )

    if any(w in q_lower for w in ("file", "hash", "macro", "exe", "sha256")):
        lines.append(
            "\n**Static File Handling Guidance:** ShadowTrace inspects files without executing them. If magic bytes mismatch the declared extension or VBA macros/scripts are detected, quarantine the file immediately and never enable macros."
        )

    if bundle.recommended_steps:
        lines.append("\n**Prioritized Next Steps:**")
        for idx, step in enumerate(bundle.recommended_steps[:4], start=1):
            lines.append(f"{idx}. {step}")

    return "\n".join(lines)


async def run_security_assistant(
    db: AsyncSession,
    *,
    payload: AssistantChatRequest,
    workspace: Workspace,
    user_id: uuid.UUID,
    settings: Settings,
    http_client: httpx.AsyncClient | None = None,
) -> AssistantChatResponse:
    """Answer user security questions grounded in workspace records using LLM or rule fallback."""
    bundle = await _gather_grounded_context(db, workspace=workspace, payload=payload)

    api_base = (settings.LLM_API_BASE_URL or "").strip().rstrip("/")
    api_key = settings.LLM_API_KEY.get_secret_value().strip() if settings.LLM_API_KEY else ""

    mode: str = "deterministic_fallback"
    model_used = "shadowtrace-rule-engine-v1"
    reply_text: str | None = None

    if api_base and api_key:
        system_prompt = (
            "You are ShadowTrace AI Security Assistant. Answer concisely and defensively in plain English. "
            "Ground all claims strictly in the provided ShadowTrace telemetry; distinguish ML/heuristic "
            "signals from confirmed external threat intelligence and never fabricate data.\n\n"
            f"GROUNDED TELEMETRY:\n{bundle.context_summary}\n"
            + "\n".join(f"- {c.label}: {c.detail}" for c in bundle.citations[:6])
        )
        messages = [{"role": "system", "content": system_prompt}]
        for turn in payload.history[-6:]:
            messages.append({"role": turn.role, "content": turn.content})
        messages.append({"role": "user", "content": payload.message})

        try:
            endpoint = api_base if api_base.endswith("/chat/completions") else f"{api_base}/chat/completions"
            if http_client is not None:
                resp = await http_client.post(
                    endpoint,
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={"model": settings.LLM_MODEL, "messages": messages, "temperature": 0.2},
                )
            else:
                async with httpx.AsyncClient(
                    timeout=settings.EXTERNAL_API_TIMEOUT_SECONDS,
                    follow_redirects=False,
                    trust_env=False,
                ) as client:
                    resp = await client.post(
                        endpoint,
                        headers={"Authorization": f"Bearer {api_key}"},
                        json={"model": settings.LLM_MODEL, "messages": messages, "temperature": 0.2},
                    )
            if resp.status_code == 200:
                content = (
                    resp.json()
                    .get("choices", [{}])[0]
                    .get("message", {})
                    .get("content", "")
                    .strip()
                )
                if content:
                    reply_text = content
                    mode = "llm"
                    model_used = settings.LLM_MODEL
        except Exception:
            reply_text = None

    if not reply_text:
        reply_text = _deterministic_rule_response(payload.message, bundle)
        mode = "deterministic_fallback"
        model_used = "shadowtrace-rule-engine-v1"

    await record_audit_event(
        db,
        action="assistant.chat",
        resource_type="ai_assistant",
        resource_id=bundle.context_id,
        workspace_id=workspace.id,
        actor_user_id=user_id,
        status="success",
        details={
            "mode": mode,
            "context_type": bundle.context_type,
            "citations_count": len(bundle.citations),
        },
    )
    await db.commit()

    return AssistantChatResponse(
        reply=reply_text,
        mode=mode,  # type: ignore[arg-type]
        model=model_used,
        grounded_context_type=bundle.context_type,
        grounded_context_id=bundle.context_id,
        citations=bundle.citations,
        recommended_steps=bundle.recommended_steps[:5],
        created_at=datetime.now(UTC),
    )
