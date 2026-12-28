"""Cross-module Threat Correlation Engine and Security Posture Score calculator."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.analyses import EmailAnalysis, FileAnalysis, LoginEvent, UrlAnalysis
from app.models.auth import Workspace, WorkspaceMember
from app.models.governance import Notification
from app.models.intelligence import IncidentIndicatorLink, SecurityIncident, ThreatIndicator
from app.services.url_features import extract_registered_domain


@dataclass(slots=True)
class CorrelationSummary:
    incidents_created: int
    incidents_updated: int
    links_created: int
    notifications_created: int
    posture_score: int


async def _notify_workspace_analysts(
    db: AsyncSession,
    *,
    workspace_id: uuid.UUID,
    incident: SecurityIncident,
    title: str,
    message: str,
    severity: str,
    category: str,
) -> int:
    member_user_ids = (
        await db.scalars(
            select(WorkspaceMember.user_id).where(
                WorkspaceMember.workspace_id == workspace_id,
                WorkspaceMember.role.in_(["owner", "admin", "analyst"]),
            )
        )
    ).all()
    created = 0
    for uid in member_user_ids:
        db.add(
            Notification(
                workspace_id=workspace_id,
                user_id=uid,
                incident_id=incident.id,
                title=title[:200],
                message=message,
                severity=severity if severity in {"info", "warning", "high", "critical"} else "high",
                category=category[:64],
            )
        )
        created += 1
    return created


async def _upsert_incident_with_links(
    db: AsyncSession,
    *,
    workspace_id: uuid.UUID,
    owner_user_id: uuid.UUID | None,
    correlation_key: str,
    title: str,
    description: str,
    severity: str,
    risk_score: int,
    evidence: dict,
    recommendations: list[str],
    indicator_links: list[tuple[ThreatIndicator, str]],
) -> tuple[bool, bool, int, int]:
    """Create or update a correlated SecurityIncident and attach missing IOC links."""
    existing = await db.scalar(
        select(SecurityIncident).where(
            SecurityIncident.workspace_id == workspace_id,
            SecurityIncident.correlation_key == correlation_key,
            SecurityIncident.status.in_(["open", "investigating"]),
        )
    )

    created = False
    updated = False
    notifs = 0

    if existing is None:
        incident = SecurityIncident(
            workspace_id=workspace_id,
            owner_user_id=owner_user_id,
            title=title[:255],
            description=description,
            severity=severity,
            status="open",
            correlation_key=correlation_key[:255],
            risk_score=max(0, min(100, risk_score)),
            evidence=evidence,
            recommendations=recommendations,
        )
        db.add(incident)
        await db.flush()
        created = True
        if severity in {"high", "critical"}:
            notifs = await _notify_workspace_analysts(
                db,
                workspace_id=workspace_id,
                incident=incident,
                title=f"New {severity.upper()} Incident: {title[:120]}",
                message=description[:400],
                severity="critical" if severity == "critical" else "high",
                category="incident_correlation",
            )
    else:
        incident = existing
        old_sev = incident.severity
        sev_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        if sev_rank.get(severity, 0) > sev_rank.get(old_sev, 0):
            incident.severity = severity
        incident.risk_score = max(incident.risk_score, min(100, risk_score))
        merged_evidence = dict(incident.evidence or {})
        merged_evidence.update(evidence)
        incident.evidence = merged_evidence
        incident.recommendations = list(dict.fromkeys([*(incident.recommendations or []), *recommendations]))
        incident.description = description
        updated = True

    links_created = 0
    seen_indicator_ids: set[uuid.UUID] = set()
    for indicator, link_reason in indicator_links:
        if indicator.id in seen_indicator_ids:
            continue
        seen_indicator_ids.add(indicator.id)
        link_exists = await db.scalar(
            select(IncidentIndicatorLink).where(
                IncidentIndicatorLink.incident_id == incident.id,
                IncidentIndicatorLink.indicator_id == indicator.id,
            )
        )
        if link_exists is None:
            db.add(
                IncidentIndicatorLink(
                    incident_id=incident.id,
                    indicator_id=indicator.id,
                    link_reason=link_reason[:255],
                )
            )
            links_created += 1

    return created, updated, links_created, notifs


async def recompute_workspace_posture_score(
    db: AsyncSession,
    workspace_id: uuid.UUID,
) -> tuple[int, str, list[str]]:
    """Calculate workspace Security Posture Score (0-100) from real DB findings."""
    incidents = (
        await db.scalars(
            select(SecurityIncident).where(SecurityIncident.workspace_id == workspace_id)
        )
    ).all()
    iocs = (
        await db.scalars(
            select(ThreatIndicator).where(ThreatIndicator.workspace_id == workspace_id)
        )
    ).all()
    url_rows = (
        await db.scalars(select(UrlAnalysis).where(UrlAnalysis.workspace_id == workspace_id))
    ).all()
    file_rows = (
        await db.scalars(select(FileAnalysis).where(FileAnalysis.workspace_id == workspace_id))
    ).all()
    email_rows = (
        await db.scalars(select(EmailAnalysis).where(EmailAnalysis.workspace_id == workspace_id))
    ).all()
    login_rows = (
        await db.scalars(select(LoginEvent).where(LoginEvent.workspace_id == workspace_id))
    ).all()

    score = 100
    factors: list[str] = []

    open_incidents = [inc for inc in incidents if inc.status in {"open", "investigating"}]
    crit_open = sum(1 for inc in open_incidents if inc.severity == "critical")
    high_open = sum(1 for inc in open_incidents if inc.severity == "high")
    med_open = sum(1 for inc in open_incidents if inc.severity == "medium")

    if crit_open:
        penalty = min(36, crit_open * 18)
        score -= penalty
        factors.append(f"-{penalty} pts: {crit_open} open critical incident(s)")
    if high_open:
        penalty = min(28, high_open * 11)
        score -= penalty
        factors.append(f"-{penalty} pts: {high_open} open high-severity incident(s)")
    if med_open:
        penalty = min(14, med_open * 5)
        score -= penalty
        factors.append(f"-{penalty} pts: {med_open} open medium incident(s)")

    confirmed_iocs = sum(1 for i in iocs if i.is_confirmed_malicious)
    if confirmed_iocs:
        penalty = min(16, confirmed_iocs * 4)
        score -= penalty
        factors.append(f"-{penalty} pts: {confirmed_iocs} confirmed malicious IOC(s)")

    malicious_scans = (
        sum(1 for u in url_rows if u.classification == "malicious")
        + sum(1 for f in file_rows if f.classification == "malicious")
        + sum(1 for e in email_rows if e.classification == "malicious")
    )
    if malicious_scans and not open_incidents:
        penalty = min(15, malicious_scans * 4)
        score -= penalty
        factors.append(f"-{penalty} pts: {malicious_scans} malicious scan artifact(s)")

    anomalous_logins = sum(1 for ev in login_rows if ev.is_anomalous)
    if login_rows and anomalous_logins:
        ratio = anomalous_logins / len(login_rows)
        penalty = min(16, max(4, round(ratio * 40)))
        score -= penalty
        factors.append(
            f"-{penalty} pts: {anomalous_logins}/{len(login_rows)} anomalous login event(s)"
        )

    score = max(0, min(100, score))
    if not factors:
        total_scans = len(url_rows) + len(file_rows) + len(email_rows) + len(login_rows)
        if total_scans == 0:
            factors.append("Baseline 100/100: No unmitigated threats or anomalies recorded yet.")
        else:
            factors.append(
                f"Strong posture: {total_scans} total telemetry item(s) inspected with zero active incidents."
            )

    grade = (
        "Strong"
        if score >= 85
        else "Guarded"
        if score >= 65
        else "Elevated"
        if score >= 40
        else "Critical"
    )

    workspace = await db.scalar(select(Workspace).where(Workspace.id == workspace_id))
    if workspace is not None:
        workspace.posture_score = score

    return score, grade, factors


async def correlate_workspace_threats(
    db: AsyncSession,
    *,
    workspace_id: uuid.UUID,
    actor_user_id: uuid.UUID | None = None,
) -> CorrelationSummary:
    """Correlate URL, File, Email, Login, and IOC telemetry into SecurityIncidents."""
    iocs = (
        await db.scalars(
            select(ThreatIndicator).where(ThreatIndicator.workspace_id == workspace_id)
        )
    ).all()
    url_rows = (
        await db.scalars(select(UrlAnalysis).where(UrlAnalysis.workspace_id == workspace_id))
    ).all()
    file_rows = (
        await db.scalars(select(FileAnalysis).where(FileAnalysis.workspace_id == workspace_id))
    ).all()
    email_rows = (
        await db.scalars(select(EmailAnalysis).where(EmailAnalysis.workspace_id == workspace_id))
    ).all()
    login_rows = (
        await db.scalars(select(LoginEvent).where(LoginEvent.workspace_id == workspace_id))
    ).all()

    ioc_by_type_val = {(i.ioc_type, i.ioc_value): i for i in iocs}

    created_count = 0
    updated_count = 0
    links_count = 0
    notifs_count = 0

    # 1. Domain correlation linking URL scans + Email links/senders sharing flagged domains
    domain_urls: dict[str, list[UrlAnalysis]] = {}
    for u in url_rows:
        if u.classification in {"suspicious", "malicious"}:
            domain_urls.setdefault(u.registered_domain.lower(), []).append(u)

    domain_emails: dict[str, list[EmailAnalysis]] = {}
    for em in email_rows:
        if em.classification in {"suspicious", "malicious"}:
            em_domains: set[str] = set()
            if em.sender_email and "@" in em.sender_email:
                em_domains.add(extract_registered_domain(em.sender_email.rsplit("@", 1)[1])[0])
            for link in em.extracted_urls or []:
                try:
                    host = link.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
                    em_domains.add(extract_registered_domain(host)[0])
                except Exception:
                    continue
            for reg_dom in em_domains:
                domain_emails.setdefault(reg_dom, []).append(em)

    all_flagged_domains = set(domain_urls.keys()) | set(domain_emails.keys())
    for dom in all_flagged_domains:
        u_list = domain_urls.get(dom, [])
        e_list = domain_emails.get(dom, [])
        max_u_risk = max((u.risk_score for u in u_list), default=0)
        max_e_risk = max((e.risk_score for e in e_list), default=0)
        cross_module = bool(u_list and e_list)
        if not cross_module and max(max_u_risk, max_e_risk) < 65:
            continue

        top_risk = min(100, max(max_u_risk, max_e_risk) + (10 if cross_module else 0))
        severity = "critical" if top_risk >= 85 else "high"
        linked_iocs: list[tuple[ThreatIndicator, str]] = []
        for u in u_list:
            ind = ioc_by_type_val.get(("url", u.normalized_url))
            if ind:
                linked_iocs.append((ind, f"URL scan flagged {u.classification} ({u.risk_score}/100)"))
        for em in e_list:
            if em.sender_email:
                ind = ioc_by_type_val.get(("email", em.sender_email))
                if ind:
                    linked_iocs.append((ind, f"Phishing email referencing domain '{dom}'"))
            for link in em.extracted_urls or []:
                ind = ioc_by_type_val.get(("url", link))
                if ind:
                    linked_iocs.append((ind, f"Email embedded link targeting '{dom}'"))

        modules = []
        if u_list:
            modules.append(f"{len(u_list)} URL scan(s)")
        if e_list:
            modules.append(f"{len(e_list)} Email analysis/analyses")

        c, u_flag, l_cnt, n_cnt = await _upsert_incident_with_links(
            db,
            workspace_id=workspace_id,
            owner_user_id=actor_user_id,
            correlation_key=f"domain:{dom}",
            title=(
                f"Cross-Module Phishing Infrastructure: {dom}"
                if cross_module
                else f"High-Risk Web Domain Activity: {dom}"
            ),
            description=(
                f"Correlated threat activity associated with domain '{dom}' across {', '.join(modules)}. "
                f"Peak risk score: {top_risk}/100."
            ),
            severity=severity,
            risk_score=top_risk,
            evidence={
                "domain": dom,
                "url_analysis_ids": [str(x.id) for x in u_list[:10]],
                "email_analysis_ids": [str(x.id) for x in e_list[:10]],
                "cross_module": cross_module,
            },
            recommendations=[
                f"Block domain '{dom}' across DNS resolvers, email gateways, and web proxies.",
                "Audit whether any user clicked links or submitted credentials to this domain.",
            ],
            indicator_links=linked_iocs,
        )
        created_count += int(c)
        updated_count += int(u_flag)
        links_count += l_cnt
        notifs_count += n_cnt

    # 2. Malicious File detections by SHA-256
    files_by_hash: dict[str, list[FileAnalysis]] = {}
    for f in file_rows:
        if f.classification == "malicious" or f.intel_verdict == "malicious":
            files_by_hash.setdefault(f.sha256_hash, []).append(f)

    for sha256, flist in files_by_hash.items():
        top_file = max(flist, key=lambda x: x.risk_score)
        severity = "critical" if top_file.risk_score >= 85 or top_file.intel_verdict == "malicious" else "high"
        linked = []
        ind = ioc_by_type_val.get(("sha256", sha256))
        if ind:
            linked.append((ind, f"Malicious file artifact '{top_file.sanitized_filename}'"))

        c, u_flag, l_cnt, n_cnt = await _upsert_incident_with_links(
            db,
            workspace_id=workspace_id,
            owner_user_id=actor_user_id,
            correlation_key=f"sha256:{sha256}",
            title=f"Malicious File Artifact Detected: {top_file.sanitized_filename}",
            description=(
                f"Zero-execution static inspection flagged '{top_file.sanitized_filename}' "
                f"({top_file.magic_type}, SHA-256 {sha256[:16]}...) with risk {top_file.risk_score}/100."
            ),
            severity=severity,
            risk_score=top_file.risk_score,
            evidence={
                "sha256": sha256,
                "filenames": sorted({f.sanitized_filename for f in flist}),
                "file_analysis_ids": [str(f.id) for f in flist[:10]],
            },
            recommendations=[
                f"Quarantine file '{top_file.sanitized_filename}' and block SHA-256 {sha256} on endpoints.",
                "Investigate the email or download source that delivered this payload.",
            ],
            indicator_links=linked,
        )
        created_count += int(c)
        updated_count += int(u_flag)
        links_count += l_cnt
        notifs_count += n_cnt

    # 3. High-risk Email Spoofing / Phishing not yet covered by domain correlation
    for em in email_rows:
        if em.classification == "malicious":
            key = f"email_subject:{em.sender_email or em.id}"
            linked = []
            if em.sender_email and ("email", em.sender_email) in ioc_by_type_val:
                linked.append((ioc_by_type_val[("email", em.sender_email)], "Malicious phishing sender"))
            c, u_flag, l_cnt, n_cnt = await _upsert_incident_with_links(
                db,
                workspace_id=workspace_id,
                owner_user_id=actor_user_id,
                correlation_key=key,
                title=f"Phishing Email Alert: {em.subject or em.sender_email or 'Suspicious Message'}",
                description=(
                    f"Email from '{em.sender_email or 'unknown'}' scored {em.risk_score}/100 "
                    f"(SPF={em.spf_status}, DKIM={em.dkim_status}, DMARC={em.dmarc_status})."
                ),
                severity="critical" if em.risk_score >= 85 else "high",
                risk_score=em.risk_score,
                evidence={
                    "email_analysis_id": str(em.id),
                    "sender_email": em.sender_email,
                    "subject": em.subject,
                    "extracted_urls": em.extracted_urls,
                },
                recommendations=[
                    "Quarantine matching messages across user mailboxes.",
                    "Block sender domain and enforce strict DMARC quarantine/reject policy.",
                ],
                indicator_links=linked,
            )
            created_count += int(c)
            updated_count += int(u_flag)
            links_count += l_cnt
            notifs_count += n_cnt

    # 4. Login Anomaly clusters by source IP
    anom_by_ip: dict[str, list[LoginEvent]] = {}
    for ev in login_rows:
        if ev.is_anomalous:
            anom_by_ip.setdefault(ev.source_ip, []).append(ev)

    for ip, ev_list in anom_by_ip.items():
        max_anom = max(float(e.anomaly_score) for e in ev_list)
        if len(ev_list) < 2 and max_anom < 0.72:
            continue
        risk_int = min(100, round(max_anom * 100))
        severity = "critical" if risk_int >= 80 or any(e.status == "success" for e in ev_list) and len(ev_list) >= 4 else "high"
        linked = []
        if ("ip", ip) in ioc_by_type_val:
            linked.append((ioc_by_type_val[("ip", ip)], f"{len(ev_list)} anomalous auth event(s)"))

        affected_users = sorted({e.username for e in ev_list})
        c, u_flag, l_cnt, n_cnt = await _upsert_incident_with_links(
            db,
            workspace_id=workspace_id,
            owner_user_id=actor_user_id,
            correlation_key=f"auth_ip:{ip}",
            title=f"Anomalous Authentication Activity from {ip}",
            description=(
                f"Detected {len(ev_list)} anomalous login event(s) from {ip} targeting "
                f"{', '.join(affected_users[:4])}. Peak anomaly score: {max_anom:.2f}."
            ),
            severity=severity,
            risk_score=risk_int,
            evidence={
                "source_ip": ip,
                "affected_users": affected_users,
                "anomalous_count": len(ev_list),
                "sample_reasons": ev_list[0].anomaly_reasons,
            },
            recommendations=[
                f"Block or rate-limit source IP {ip} at the identity/edge firewall.",
                f"Verify session history and rotate credentials + MFA for: {', '.join(affected_users[:4])}.",
            ],
            indicator_links=linked,
        )
        created_count += int(c)
        updated_count += int(u_flag)
        links_count += l_cnt
        notifs_count += n_cnt

    posture_score, _, _ = await recompute_workspace_posture_score(db, workspace_id)
    await db.flush()
    return CorrelationSummary(
        incidents_created=created_count,
        incidents_updated=updated_count,
        links_created=links_count,
        notifications_created=notifs_count,
        posture_score=posture_score,
    )
