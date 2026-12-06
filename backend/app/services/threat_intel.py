"""External threat intelligence adapters (VirusTotal & URLhaus) with strict isolation."""

import base64
import hashlib

import httpx

from app.core.config import Settings
from app.schemas.url_analysis import IntelProviderStatus, IntelVerification
from app.services.cache import get_cached_json, set_cached_json


def _vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


async def _check_virustotal_url(
    url: str,
    settings: Settings,
    http_client: httpx.AsyncClient,
) -> IntelProviderStatus:
    api_key = (
        settings.VIRUSTOTAL_API_KEY.get_secret_value().strip()
        if settings.VIRUSTOTAL_API_KEY
        else ""
    )
    if not api_key:
        return IntelProviderStatus(
            provider="virustotal",
            status="not_configured",
            verdict="unavailable",
            detail="VIRUSTOTAL_API_KEY is not configured.",
        )

    try:
        resp = await http_client.get(
            f"https://www.virustotal.com/api/v3/urls/{_vt_url_id(url)}",
            headers={"x-apikey": api_key},
        )
        if resp.status_code == 404:
            return IntelProviderStatus(
                provider="virustotal",
                status="ok",
                verdict="unavailable",
                detail="URL has no prior VirusTotal report.",
            )
        if resp.status_code != 200:
            return IntelProviderStatus(
                provider="virustotal",
                status="error",
                verdict="unavailable",
                detail=f"VirusTotal returned HTTP {resp.status_code}.",
            )

        stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        total = sum(
            int(stats.get(k, 0) or 0)
            for k in ("malicious", "suspicious", "harmless", "undetected")
        )
        verdict = (
            "malicious"
            if malicious >= 2
            else "suspicious"
            if (malicious == 1 or suspicious >= 2)
            else "clean"
        )
        return IntelProviderStatus(
            provider="virustotal",
            status="ok",
            verdict=verdict,  # type: ignore[arg-type]
            detections=malicious + suspicious,
            total_engines=total,
            detail=f"{malicious} malicious, {suspicious} suspicious out of {total} engines.",
        )
    except Exception as exc:
        return IntelProviderStatus(
            provider="virustotal",
            status="unavailable",
            verdict="unavailable",
            detail=f"VirusTotal request unavailable: {type(exc).__name__}",
        )


async def _check_urlhaus_url(
    url: str,
    settings: Settings,
    http_client: httpx.AsyncClient,
) -> IntelProviderStatus:
    auth_key = (
        settings.URLHAUS_AUTH_KEY.get_secret_value().strip()
        if settings.URLHAUS_AUTH_KEY
        else ""
    )
    if not auth_key:
        return IntelProviderStatus(
            provider="urlhaus",
            status="not_configured",
            verdict="unavailable",
            detail="URLHAUS_AUTH_KEY is not configured.",
        )

    try:
        resp = await http_client.post(
            "https://urlhaus-api.abuse.ch/v1/url/",
            headers={"Auth-Key": auth_key},
            data={"url": url},
        )
        if resp.status_code != 200:
            return IntelProviderStatus(
                provider="urlhaus",
                status="error",
                verdict="unavailable",
                detail=f"URLhaus returned HTTP {resp.status_code}.",
            )

        body = resp.json()
        qstatus = str(body.get("query_status", ""))
        if qstatus == "ok":
            threat = str(body.get("threat", "malware_download"))
            return IntelProviderStatus(
                provider="urlhaus",
                status="ok",
                verdict="malicious",
                detections=1,
                total_engines=1,
                detail=f"Confirmed listed in URLhaus ({threat}).",
            )
        if qstatus == "no_results":
            return IntelProviderStatus(
                provider="urlhaus",
                status="ok",
                verdict="clean",
                detections=0,
                total_engines=1,
                detail="No matching entry in URLhaus.",
            )
        return IntelProviderStatus(
            provider="urlhaus",
            status="unavailable",
            verdict="unavailable",
            detail=f"URLhaus status: {qstatus or 'unknown'}",
        )
    except Exception as exc:
        return IntelProviderStatus(
            provider="urlhaus",
            status="unavailable",
            verdict="unavailable",
            detail=f"URLhaus request unavailable: {type(exc).__name__}",
        )


async def verify_url_threat_intel(
    url: str,
    settings: Settings,
    *,
    client: httpx.AsyncClient | None = None,
) -> IntelVerification:
    """Query configured external threat intelligence feeds without conflating with heuristics."""
    cache_key = f"intel:url:{hashlib.sha256(url.encode('utf-8')).hexdigest()}"
    cached = await get_cached_json(cache_key, settings)
    if isinstance(cached, dict):
        return IntelVerification.model_validate(cached)

    timeout = min(settings.EXTERNAL_API_TIMEOUT_SECONDS, 6.0)
    if client is not None:
        vt = await _check_virustotal_url(url, settings, client)
        uh = await _check_urlhaus_url(url, settings, client)
    else:
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
        ) as owned_client:
            vt = await _check_virustotal_url(url, settings, owned_client)
            uh = await _check_urlhaus_url(url, settings, owned_client)

    providers = [vt, uh]
    verdicts = [p.verdict for p in providers if p.status == "ok" and p.verdict != "unavailable"]
    total_detections = sum(p.detections for p in providers)

    if "malicious" in verdicts:
        overall = "malicious"
        confirmed = True
        summary = "Confirmed malicious indicator match from external threat intelligence."
    elif "suspicious" in verdicts:
        overall = "suspicious"
        confirmed = False
        summary = "External threat intelligence flagged suspicious signals."
    elif verdicts and all(v == "clean" for v in verdicts):
        overall = "clean"
        confirmed = False
        summary = "Queried external threat intelligence feeds reported no detections."
    elif all(p.status == "not_configured" for p in providers):
        overall = "unavailable"
        confirmed = False
        summary = (
            "External threat intelligence API keys are not configured; verdict reflects "
            "local lexical, SSRF/redirect, and domain-age signals only."
        )
    else:
        overall = "unavailable"
        confirmed = False
        summary = "External threat intelligence feeds were unavailable or returned no record."

    result = IntelVerification(
        verdict=overall,  # type: ignore[arg-type]
        confirmed_malicious=confirmed,
        detections=total_detections,
        summary=summary,
        providers=providers,
    )
    if any(p.status == "ok" for p in providers):
        await set_cached_json(cache_key, result.model_dump(mode="json"), ttl_seconds=900, settings=settings)
    return result


async def _check_virustotal_hash(
    sha256_hash: str,
    settings: Settings,
    http_client: httpx.AsyncClient,
) -> IntelProviderStatus:
    api_key = (
        settings.VIRUSTOTAL_API_KEY.get_secret_value().strip()
        if settings.VIRUSTOTAL_API_KEY
        else ""
    )
    if not api_key:
        return IntelProviderStatus(
            provider="virustotal",
            status="not_configured",
            verdict="unavailable",
            detail="VIRUSTOTAL_API_KEY is not configured.",
        )

    try:
        resp = await http_client.get(
            f"https://www.virustotal.com/api/v3/files/{sha256_hash}",
            headers={"x-apikey": api_key},
        )
        if resp.status_code == 404:
            return IntelProviderStatus(
                provider="virustotal",
                status="ok",
                verdict="unavailable",
                detail="File SHA-256 has no prior VirusTotal report.",
            )
        if resp.status_code != 200:
            return IntelProviderStatus(
                provider="virustotal",
                status="error",
                verdict="unavailable",
                detail=f"VirusTotal returned HTTP {resp.status_code}.",
            )

        stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        total = sum(
            int(stats.get(k, 0) or 0)
            for k in ("malicious", "suspicious", "harmless", "undetected")
        )
        verdict = (
            "malicious"
            if malicious >= 2
            else "suspicious"
            if (malicious == 1 or suspicious >= 2)
            else "clean"
        )
        return IntelProviderStatus(
            provider="virustotal",
            status="ok",
            verdict=verdict,  # type: ignore[arg-type]
            detections=malicious + suspicious,
            total_engines=total,
            detail=f"{malicious} malicious, {suspicious} suspicious out of {total} engines.",
        )
    except Exception as exc:
        return IntelProviderStatus(
            provider="virustotal",
            status="unavailable",
            verdict="unavailable",
            detail=f"VirusTotal hash request unavailable: {type(exc).__name__}",
        )


async def verify_hash_threat_intel(
    sha256_hash: str,
    settings: Settings,
    *,
    client: httpx.AsyncClient | None = None,
) -> IntelVerification:
    """Query configured external file-hash intelligence using only the SHA-256 digest."""
    normalized_hash = sha256_hash.strip().lower()
    cache_key = f"intel:sha256:{normalized_hash}"
    cached = await get_cached_json(cache_key, settings)
    if isinstance(cached, dict):
        return IntelVerification.model_validate(cached)

    timeout = min(settings.EXTERNAL_API_TIMEOUT_SECONDS, 6.0)
    if client is not None:
        vt = await _check_virustotal_hash(normalized_hash, settings, client)
    else:
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
        ) as owned_client:
            vt = await _check_virustotal_hash(normalized_hash, settings, owned_client)

    providers = [vt]
    if vt.status == "ok" and vt.verdict == "malicious":
        overall = "malicious"
        confirmed = True
        summary = "Confirmed malware hash match from external threat intelligence."
    elif vt.status == "ok" and vt.verdict == "suspicious":
        overall = "suspicious"
        confirmed = False
        summary = "External hash intelligence flagged suspicious detections."
    elif vt.status == "ok" and vt.verdict == "clean":
        overall = "clean"
        confirmed = False
        summary = "External hash intelligence reported zero detections."
    elif vt.status == "not_configured":
        overall = "unavailable"
        confirmed = False
        summary = (
            "External hash intelligence API keys are not configured; verdict reflects "
            "zero-execution static file inspection only."
        )
    else:
        overall = "unavailable"
        confirmed = False
        summary = "External hash intelligence returned no prior record or was unavailable."

    result = IntelVerification(
        verdict=overall,  # type: ignore[arg-type]
        confirmed_malicious=confirmed,
        detections=vt.detections,
        summary=summary,
        providers=providers,
    )
    if vt.status == "ok":
        await set_cached_json(
            cache_key, result.model_dump(mode="json"), ttl_seconds=900, settings=settings
        )
    return result
