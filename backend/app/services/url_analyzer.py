"""URL threat analysis orchestrator: lexical signals, SSRF-safe redirects, RDAP, and persistence."""

import uuid
from datetime import UTC, datetime
from urllib.parse import urljoin

import httpx
from fastapi import Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.models.analyses import UrlAnalysis
from app.models.intelligence import ThreatIndicator
from app.schemas.url_analysis import (
    IntelVerification,
    MlPredictionSummary,
    RedirectHop,
    UrlAnalysisResponse,
    UrlAnalyzeRequest,
    UrlIndicator,
    UrlLexicalFeatures,
)
from app.services.audit import record_audit_event
from app.services.auth_service import ensure_utc
from app.services.correlation import correlate_workspace_threats
from app.services.ml_inference import UrlMlPrediction, predict_url_phishing
from app.services.network_safety import SsrfBlockedError, resolve_and_validate_target
from app.services.rdap import RdapLookupResult, lookup_domain_age_rdap
from app.services.threat_intel import verify_url_threat_intel
from app.services.url_features import ParsedUrlContext, normalize_and_parse_url

MAX_REDIRECT_HOPS = 5


async def inspect_redirect_chain(
    start_url: str,
    settings: Settings,
    *,
    client: httpx.AsyncClient | None = None,
) -> tuple[list[RedirectHop], str, str | None]:
    """Trace HTTP redirects manually while enforcing SSRF checks before every hop."""
    hops: list[RedirectHop] = []
    visited: set[str] = set()
    current_url = start_url
    timeout = min(settings.EXTERNAL_API_TIMEOUT_SECONDS, 4.0)

    async def _trace(http_client: httpx.AsyncClient) -> tuple[list[RedirectHop], str, str | None]:
        nonlocal current_url
        for step in range(1, MAX_REDIRECT_HOPS + 1):
            try:
                await resolve_and_validate_target(current_url)
            except SsrfBlockedError as exc:
                hops.append(
                    RedirectHop(
                        step=step,
                        url=current_url,
                        blocked_reason=exc.reason,
                    )
                )
                return hops, "blocked_ssrf", exc.reason
            except ConnectionError:
                hops.append(RedirectHop(step=step, url=current_url))
                return hops, "unreachable", None

            if current_url in visited:
                hops.append(
                    RedirectHop(
                        step=step,
                        url=current_url,
                        blocked_reason="Redirect loop detected",
                    )
                )
                return hops, "ok", None
            visited.add(current_url)

            try:
                resp = await http_client.head(current_url)
                if resp.status_code == 405:
                    async with http_client.stream("GET", current_url) as stream_resp:
                        status_code = stream_resp.status_code
                        location = stream_resp.headers.get("Location")
                else:
                    status_code = resp.status_code
                    location = resp.headers.get("Location")
            except httpx.HTTPError:
                hops.append(RedirectHop(step=step, url=current_url))
                return hops, "unreachable", None

            next_url = urljoin(current_url, location) if location else None
            hops.append(
                RedirectHop(
                    step=step,
                    url=current_url,
                    status_code=status_code,
                    location=next_url,
                )
            )
            if status_code in {301, 302, 303, 307, 308} and next_url:
                current_url = next_url
                continue
            return hops, "ok", None

        return hops, "ok", None

    if client is not None:
        return await _trace(client)
    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": "ShadowTrace-URL-Inspector/0.1"},
    ) as owned_client:
        return await _trace(owned_client)


def _evaluate_indicators_and_score(
    ctx: ParsedUrlContext,
    *,
    hops: list[RedirectHop],
    network_status: str,
    ssrf_reason: str | None,
    rdap: RdapLookupResult,
    intel: IntelVerification,
    ml_pred: UrlMlPrediction | None = None,
) -> tuple[int, str, list[UrlIndicator]]:
    f = ctx.features
    indicators: list[UrlIndicator] = []

    if network_status == "blocked_ssrf" and ssrf_reason:
        indicators.append(
            UrlIndicator(
                code="ssrf_target_blocked",
                label="Internal / Restricted Network Target",
                category="ssrf",
                severity="critical",
                weight=45,
                evidence=ssrf_reason,
                detail="URL or redirect hop attempted to target a loopback, private RFC-1918, or metadata address.",
            )
        )

    if f.has_userinfo:
        indicators.append(
            UrlIndicator(
                code="embedded_userinfo",
                label="Embedded Credentials / @ Authority Masking",
                category="lexical",
                severity="high",
                weight=30,
                evidence=ctx.normalized_url[:120],
                detail="Contains '@' userinfo syntax often used to disguise the true destination host.",
            )
        )

    if f.has_ip_literal:
        indicators.append(
            UrlIndicator(
                code="ip_literal_host",
                label="Direct IP Literal Host",
                category="lexical",
                severity="high",
                weight=25,
                evidence=ctx.hostname,
                detail="Uses a raw or obfuscated IP address rather than an established domain name.",
            )
        )

    if f.has_punycode:
        indicators.append(
            UrlIndicator(
                code="idn_punycode",
                label="Internationalized Punycode Domain",
                category="lexical",
                severity="high",
                weight=25,
                evidence=ctx.hostname,
                detail="Contains 'xn--' Punycode labels which may represent homograph lookalike characters.",
            )
        )

    if f.brand_impersonation_hits:
        indicators.append(
            UrlIndicator(
                code="brand_impersonation",
                label="Potential Brand Impersonation",
                category="lexical",
                severity="high",
                weight=28,
                evidence=", ".join(f.brand_impersonation_hits),
                detail="References well-known brand terms outside the brand's official registered domain.",
            )
        )

    if f.has_executable_extension:
        indicators.append(
            UrlIndicator(
                code="executable_payload_url",
                label="Direct Executable / Archive Path",
                category="lexical",
                severity="high",
                weight=24,
                evidence=ctx.path,
                detail="Path terminates in an executable, script, or archive extension commonly used in malware delivery.",
            )
        )

    if not f.has_https:
        indicators.append(
            UrlIndicator(
                code="missing_https",
                label="Unencrypted HTTP Scheme",
                category="lexical",
                severity="medium",
                weight=12,
                evidence=ctx.scheme,
                detail="Does not use HTTPS encryption; credentials or payloads are exposed in transit.",
            )
        )

    if f.has_suspicious_tld:
        indicators.append(
            UrlIndicator(
                code="high_risk_tld",
                label="Frequently Abused Top-Level Domain",
                category="lexical",
                severity="medium",
                weight=14,
                evidence=f".{ctx.tld}",
                detail="Uses a TLD statistically overrepresented in disposable phishing campaigns.",
            )
        )

    if f.subdomain_count >= 3:
        indicators.append(
            UrlIndicator(
                code="excessive_subdomains",
                label="Deep Subdomain Nesting",
                category="lexical",
                severity="medium",
                weight=14,
                evidence=f"{f.subdomain_count} subdomains on {ctx.registered_domain}",
                detail="Multi-level subdomains are frequently used to mimic legitimate hostnames on the left side.",
            )
        )

    if f.phishing_keyword_hits:
        weight = min(22, 7 + len(f.phishing_keyword_hits) * 5)
        indicators.append(
            UrlIndicator(
                code="phishing_keywords",
                label="Credential / Urgency Keywords",
                category="lexical",
                severity="medium" if len(f.phishing_keyword_hits) < 3 else "high",
                weight=weight,
                evidence=", ".join(f.phishing_keyword_hits[:6]),
                detail="URL contains authentication, verification, or urgency vocabulary common in phishing lures.",
            )
        )

    if f.is_shortener:
        indicators.append(
            UrlIndicator(
                code="url_shortener",
                label="URL Shortener Service",
                category="lexical",
                severity="medium",
                weight=14,
                evidence=ctx.registered_domain,
                detail="Obfuscates the final destination behind a link-shortening redirector.",
            )
        )

    if f.has_non_standard_port:
        indicators.append(
            UrlIndicator(
                code="non_standard_port",
                label="Non-Standard Port",
                category="lexical",
                severity="medium",
                weight=12,
                evidence=str(ctx.port),
                detail="Targets a port other than standard HTTP/HTTPS (80/443).",
            )
        )

    if f.url_length > 90 or f.domain_entropy > 3.7 or f.hyphen_count >= 3:
        indicators.append(
            UrlIndicator(
                code="structural_obfuscation",
                label="High Entropy or Long Obfuscated Structure",
                category="lexical",
                severity="low",
                weight=10,
                evidence=f"len={f.url_length}, hyphens={f.hyphen_count}, entropy={f.domain_entropy}",
                detail="Length, hyphenation, or character randomness resembles generated or obfuscated phishing URLs.",
            )
        )

    redirect_count = max(0, len(hops) - 1)
    if redirect_count >= 2:
        final_url = hops[-1].url
        indicators.append(
            UrlIndicator(
                code="multi_hop_redirect",
                label="Multi-Hop Redirect Chain",
                category="network",
                severity="medium",
                weight=12,
                evidence=f"{redirect_count} redirects -> {final_url[:100]}",
                detail="URL traverses multiple HTTP redirects before reaching its final target.",
            )
        )

    if rdap.status == "ok" and rdap.domain_age_days is not None:
        if rdap.domain_age_days < 30:
            indicators.append(
                UrlIndicator(
                    code="newly_registered_domain",
                    label="Newly Registered Domain (<30 Days)",
                    category="domain_age",
                    severity="high",
                    weight=24,
                    evidence=f"{rdap.domain_age_days} days old",
                    detail="Very recently registered domains are strongly correlated with short-lived phishing sites.",
                )
            )
        elif rdap.domain_age_days < 90:
            indicators.append(
                UrlIndicator(
                    code="young_domain",
                    label="Young Domain (<90 Days)",
                    category="domain_age",
                    severity="medium",
                    weight=12,
                    evidence=f"{rdap.domain_age_days} days old",
                    detail="Domain was registered within the last three months.",
                )
            )

    if intel.verdict == "malicious":
        indicators.append(
            UrlIndicator(
                code="external_intel_malicious",
                label="Confirmed External Threat Intel Match",
                category="external_intel",
                severity="critical",
                weight=50,
                evidence=f"{intel.detections} detection(s)",
                detail=intel.summary,
            )
        )
    elif intel.verdict == "suspicious":
        indicators.append(
            UrlIndicator(
                code="external_intel_suspicious",
                label="Suspicious External Threat Intel Match",
                category="external_intel",
                severity="high",
                weight=25,
                evidence=f"{intel.detections} detection(s)",
                detail=intel.summary,
            )
        )

    if ml_pred and ml_pred.available and ml_pred.probability is not None:
        if ml_pred.probability >= 0.75:
            indicators.append(
                UrlIndicator(
                    code="ml_high_phishing_probability",
                    label="ML Phishing Classifier High Confidence",
                    category="lexical",
                    severity="high",
                    weight=22,
                    evidence=f"{ml_pred.probability:.1%} ({ml_pred.model_version})",
                    detail="Trained XGBoost URL model flagged strong similarity to phishing lexical patterns"
                    + (f": {', '.join(ml_pred.drivers[:3])}." if ml_pred.drivers else "."),
                )
            )
        elif ml_pred.probability >= 0.45:
            indicators.append(
                UrlIndicator(
                    code="ml_moderate_phishing_probability",
                    label="ML Phishing Classifier Moderate Signal",
                    category="lexical",
                    severity="medium",
                    weight=10,
                    evidence=f"{ml_pred.probability:.1%} ({ml_pred.model_version})",
                    detail="Trained XGBoost URL model detected moderate structural similarity to suspicious URLs.",
                )
            )

    raw_score = sum(ind.weight for ind in indicators)
    if intel.confirmed_malicious:
        raw_score = max(raw_score, 85)
    risk_score = min(100, raw_score)

    if risk_score >= 65:
        classification = "malicious"
    elif risk_score >= 30:
        classification = "suspicious"
    else:
        classification = "benign"

    return risk_score, classification, indicators


def _build_narrative(
    ctx: ParsedUrlContext,
    *,
    risk_score: int,
    classification: str,
    indicators: list[UrlIndicator],
    intel: IntelVerification,
) -> tuple[str, str]:
    if not indicators:
        explanation = (
            f"Analyzed {ctx.normalized_url} (domain '{ctx.registered_domain}'). "
            "No lexical phishing signals, unsafe redirects, or external threat-intel detections "
            f"were triggered (risk score {risk_score}/100, classification: {classification})."
        )
        action = (
            "No immediate indicators found. Verify sender context before submitting sensitive "
            "credentials, especially if the link arrived unsolicited."
        )
        return explanation, action

    top_labels = ", ".join(ind.label for ind in indicators[:4])
    explanation = (
        f"URL '{ctx.registered_domain}' scored {risk_score}/100 ({classification}) based on "
        f"{len(indicators)} signal(s): {top_labels}. "
        f"Threat-intel status: {intel.verdict} ({intel.summary})"
    )

    if classification == "malicious":
        action = (
            "Do not open this URL or enter credentials. Block the domain/URL at your DNS or web "
            "gateway, purge any matching emails, and reset credentials if anyone interacted with it."
        )
    elif classification == "suspicious":
        action = (
            "Treat with caution and avoid authenticating through this link. Independently navigate "
            "to the service's official domain and verify the source before trusting it."
        )
    else:
        action = (
            "Low heuristic risk detected, though minor structural traits appeared. Proceed only if "
            "you recognize the destination and expected the link."
        )
    return explanation, action


async def _upsert_url_ioc(
    db: AsyncSession,
    *,
    workspace_id: uuid.UUID,
    user_id: uuid.UUID,
    normalized_url: str,
    classification: str,
    risk_score: int,
    intel: IntelVerification,
) -> None:
    if classification == "benign" and not intel.confirmed_malicious:
        return

    severity = "critical" if risk_score >= 85 else "high" if classification == "malicious" else "medium"
    source = "external_intel" if intel.confirmed_malicious else "static_heuristic"
    now = datetime.now(UTC)

    existing = await db.scalar(
        select(ThreatIndicator).where(
            ThreatIndicator.workspace_id == workspace_id,
            ThreatIndicator.ioc_type == "url",
            ThreatIndicator.ioc_value == normalized_url,
        )
    )
    if existing is not None:
        existing.last_seen_at = now
        existing.severity = severity
        existing.confidence = round(risk_score / 100.0, 2)
        if intel.confirmed_malicious:
            existing.is_confirmed_malicious = True
            existing.source = "external_intel"
        return

    db.add(
        ThreatIndicator(
            workspace_id=workspace_id,
            created_by_user_id=user_id,
            ioc_type="url",
            ioc_value=normalized_url,
            category="phishing_or_suspicious_url",
            severity=severity,
            confidence=round(risk_score / 100.0, 2),
            source=source,
            is_confirmed_malicious=intel.confirmed_malicious,
            tags=["url-analyzer", classification],
            first_seen_at=now,
            last_seen_at=now,
        )
    )


def url_record_to_response(
    record: UrlAnalysis,
    *,
    features: UrlLexicalFeatures,
    rdap_status: str = "unavailable",
    domain_registrar: str | None = None,
    network_status: str = "skipped",
    intel: IntelVerification | None = None,
) -> UrlAnalysisResponse:
    """Map a persisted UrlAnalysis ORM record to the API response contract."""
    intel_obj = intel or IntelVerification(
        verdict=record.intel_verdict,  # type: ignore[arg-type]
        confirmed_malicious=record.intel_verdict == "malicious",
        detections=0,
        summary=f"Recorded external threat intelligence verdict: {record.intel_verdict}.",
        providers=[],
    )
    indicators = [UrlIndicator.model_validate(item) for item in (record.indicators or [])]
    redirect_chain = [RedirectHop.model_validate(item) for item in (record.redirect_chain or [])]

    return UrlAnalysisResponse(
        id=record.id,
        workspace_id=record.workspace_id,
        submitted_url=record.submitted_url,
        normalized_url=record.normalized_url,
        registered_domain=record.registered_domain,
        risk_score=record.risk_score,
        classification=record.classification,  # type: ignore[arg-type]
        has_https=record.has_https,
        is_shortener=record.is_shortener,
        domain_age_days=record.domain_age_days,
        domain_registrar=domain_registrar,
        rdap_status=rdap_status,  # type: ignore[arg-type]
        network_status=network_status,  # type: ignore[arg-type]
        lexical_features=features,
        indicators=indicators,
        redirect_chain=redirect_chain,
        ml_prediction=MlPredictionSummary(
            status="pending_phase_6" if record.ml_probability is None else "active",
            probability=record.ml_probability,
            model_version=record.ml_model_version,
            summary=(
                "Supervised URL ML classifier unavailable; using lexical, SSRF/redirect, and RDAP scoring."
                if record.ml_probability is None
                else f"Model {record.ml_model_version} predicted {record.ml_probability:.2%} phishing probability (separate from verified threat intel)."
            ),
        ),
        intel_verification=intel_obj,
        explanation=record.explanation,
        recommended_action=record.recommended_action,
        created_at=ensure_utc(record.created_at),
    )


async def analyze_and_persist_url(
    db: AsyncSession,
    *,
    payload: UrlAnalyzeRequest,
    workspace_id: uuid.UUID,
    user_id: uuid.UUID,
    settings: Settings,
    request: Request | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> UrlAnalysisResponse:
    """Execute full SSRF-safe URL threat inspection, persist result, IOC, and audit event."""
    ctx = normalize_and_parse_url(payload.url)

    hops: list[RedirectHop] = []
    network_status = "skipped"
    ssrf_reason: str | None = None
    rdap_result = RdapLookupResult(status="skipped")
    intel_result = IntelVerification(
        verdict="unavailable",
        confirmed_malicious=False,
        detections=0,
        summary="Network inspection skipped by caller.",
        providers=[],
    )

    if payload.inspect_network:
        hops, network_status, ssrf_reason = await inspect_redirect_chain(
            ctx.normalized_url, settings, client=http_client
        )
        if network_status != "blocked_ssrf":
            rdap_result = await lookup_domain_age_rdap(
                ctx.registered_domain, settings, client=http_client
            )
            intel_result = await verify_url_threat_intel(
                ctx.normalized_url, settings, client=http_client
            )
        else:
            intel_result = IntelVerification(
                verdict="unavailable",
                confirmed_malicious=False,
                detections=0,
                summary="External lookups skipped because target failed SSRF safety validation.",
                providers=[],
            )
    else:
        # Even when network probing is disabled, enforce static SSRF hostname/IP checks.
        try:
            from app.services.network_safety import validate_hostname_syntax

            validate_hostname_syntax(ctx.normalized_url)
        except SsrfBlockedError as exc:
            network_status = "blocked_ssrf"
            ssrf_reason = exc.reason

    ml_pred = predict_url_phishing(ctx.features)

    risk_score, classification, indicators = _evaluate_indicators_and_score(
        ctx,
        hops=hops,
        network_status=network_status,
        ssrf_reason=ssrf_reason,
        rdap=rdap_result,
        intel=intel_result,
        ml_pred=ml_pred,
    )
    explanation, recommended_action = _build_narrative(
        ctx,
        risk_score=risk_score,
        classification=classification,
        indicators=indicators,
        intel=intel_result,
    )

    record = UrlAnalysis(
        workspace_id=workspace_id,
        user_id=user_id,
        submitted_url=ctx.submitted_url,
        normalized_url=ctx.normalized_url,
        registered_domain=ctx.registered_domain,
        risk_score=risk_score,
        classification=classification,
        ml_probability=ml_pred.probability,
        ml_model_version=ml_pred.model_version,
        intel_verdict=intel_result.verdict,
        indicators=[ind.model_dump(mode="json") for ind in indicators],
        redirect_chain=[hop.model_dump(mode="json") for hop in hops],
        domain_age_days=rdap_result.domain_age_days,
        has_https=ctx.features.has_https,
        is_shortener=ctx.features.is_shortener,
        explanation=explanation,
        recommended_action=recommended_action,
    )
    db.add(record)
    await db.flush()

    await _upsert_url_ioc(
        db,
        workspace_id=workspace_id,
        user_id=user_id,
        normalized_url=ctx.normalized_url,
        classification=classification,
        risk_score=risk_score,
        intel=intel_result,
    )
    await db.flush()
    await correlate_workspace_threats(db, workspace_id=workspace_id, actor_user_id=user_id)
    await record_audit_event(
        db,
        action="analysis.url",
        resource_type="url_analysis",
        resource_id=str(record.id),
        workspace_id=workspace_id,
        actor_user_id=user_id,
        status="success",
        request=request,
        details={
            "registered_domain": ctx.registered_domain,
            "classification": classification,
            "risk_score": risk_score,
            "network_status": network_status,
        },
    )
    await db.commit()
    await db.refresh(record)

    return url_record_to_response(
        record,
        features=ctx.features,
        rdap_status=rdap_result.status,
        domain_registrar=rdap_result.registrar,
        network_status=network_status,
        intel=intel_result,
    )
