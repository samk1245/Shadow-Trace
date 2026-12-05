"""SSRF-guarded RDAP domain age lookup with TTL caching and graceful fallback."""

import ipaddress
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urljoin

import httpx

from app.core.config import Settings
from app.services.cache import get_cached_json, set_cached_json
from app.services.network_safety import SsrfBlockedError, resolve_and_validate_target

_RDAP_BASE_URL = "https://rdap.org/domain/"


@dataclass(slots=True)
class RdapLookupResult:
    status: str  # "ok" | "unavailable" | "skipped"
    domain_age_days: int | None = None
    registrar: str | None = None
    registered_at: datetime | None = None


def _parse_iso_datetime(value: str) -> datetime | None:
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _extract_registrar(payload: dict) -> str | None:
    for entity in payload.get("entities") or []:
        if "registrar" not in (entity.get("roles") or []):
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                    return str(prop[3])[:120]
        if entity.get("handle"):
            return str(entity["handle"])[:120]
    return None


def parse_rdap_payload(payload: dict) -> RdapLookupResult:
    """Extract domain creation date, age in days, and registrar from RDAP JSON."""
    registration_dt: datetime | None = None
    for event in payload.get("events") or []:
        action = str(event.get("eventAction", "")).lower()
        if action in {"registration", "created"} and event.get("eventDate"):
            registration_dt = _parse_iso_datetime(str(event["eventDate"]))
            if registration_dt is not None:
                break

    if registration_dt is None:
        return RdapLookupResult(status="unavailable", registrar=_extract_registrar(payload))

    age_days = max(0, (datetime.now(UTC) - registration_dt).days)
    return RdapLookupResult(
        status="ok",
        domain_age_days=age_days,
        registrar=_extract_registrar(payload),
        registered_at=registration_dt,
    )


async def lookup_domain_age_rdap(
    registered_domain: str,
    settings: Settings,
    *,
    client: httpx.AsyncClient | None = None,
) -> RdapLookupResult:
    """Query public RDAP metadata for domain registration age safely."""
    try:
        ipaddress.ip_address(registered_domain.strip("[]"))
        return RdapLookupResult(status="skipped")
    except ValueError:
        pass

    cache_key = f"rdap:domain:{registered_domain.lower()}"
    cached = await get_cached_json(cache_key, settings)
    if isinstance(cached, dict):
        return RdapLookupResult(
            status=str(cached.get("status", "unavailable")),
            domain_age_days=cached.get("domain_age_days"),
            registrar=cached.get("registrar"),
        )

    timeout = min(settings.EXTERNAL_API_TIMEOUT_SECONDS, 4.0)
    current_url = f"{_RDAP_BASE_URL}{registered_domain}"

    async def _query(http_client: httpx.AsyncClient) -> RdapLookupResult:
        url = current_url
        for _ in range(4):
            try:
                await resolve_and_validate_target(url)
            except (SsrfBlockedError, ConnectionError):
                return RdapLookupResult(status="unavailable")

            resp = await http_client.get(
                url,
                headers={"Accept": "application/rdap+json, application/json"},
            )
            if resp.status_code in {301, 302, 303, 307, 308}:
                location = resp.headers.get("Location")
                if not location:
                    return RdapLookupResult(status="unavailable")
                url = urljoin(url, location)
                continue
            if resp.status_code != 200:
                return RdapLookupResult(status="unavailable")

            result = parse_rdap_payload(resp.json())
            await set_cached_json(
                cache_key,
                {
                    "status": result.status,
                    "domain_age_days": result.domain_age_days,
                    "registrar": result.registrar,
                },
                ttl_seconds=3600,
                settings=settings,
            )
            return result
        return RdapLookupResult(status="unavailable")

    try:
        if client is not None:
            return await _query(client)
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
        ) as owned_client:
            return await _query(owned_client)
    except Exception:
        return RdapLookupResult(status="unavailable")
