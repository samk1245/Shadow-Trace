"""SSRF-safe URL target validation and public IP resolution guards."""

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_CARRIER_BENCHMARK_NET = ipaddress.ip_network("198.18.0.0/15")
_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}
_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
}
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".lan")


class SsrfBlockedError(Exception):
    """Raised when a URL resolves to or targets an unsafe internal network resource."""

    def __init__(self, reason: str, *, resolved_ip: str | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.resolved_ip = resolved_ip


@dataclass(slots=True)
class ValidatedTarget:
    url: str
    hostname: str
    port: int
    resolved_ips: list[str]


def is_ip_address_public(raw_ip: str) -> tuple[bool, str | None]:
    """Verify an IP address is strictly publicly routable (not private/loopback/metadata)."""
    try:
        ip_obj = ipaddress.ip_address(raw_ip.split("%", 1)[0])
    except ValueError:
        return False, "Unparseable IP address"

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if ip_obj in _METADATA_IPS:
        return False, f"Cloud metadata IP blocked ({ip_obj})"
    if ip_obj.is_loopback:
        return False, f"Loopback IP blocked ({ip_obj})"
    if ip_obj.is_private:
        return False, f"Private RFC-1918/ULA IP blocked ({ip_obj})"
    if ip_obj.is_link_local:
        return False, f"Link-local IP blocked ({ip_obj})"
    if ip_obj.is_multicast:
        return False, f"Multicast IP blocked ({ip_obj})"
    if ip_obj.is_reserved or ip_obj.is_unspecified:
        return False, f"Reserved/unspecified IP blocked ({ip_obj})"
    if isinstance(ip_obj, ipaddress.IPv4Address) and (
        ip_obj in _CGNAT_NETWORK or ip_obj in _CARRIER_BENCHMARK_NET
    ):
        return False, f"Shared/benchmark IP range blocked ({ip_obj})"
    if not ip_obj.is_global:
        return False, f"Non-global IP blocked ({ip_obj})"

    return True, None


def _detect_obfuscated_ip_literal(hostname: str) -> str | None:
    """Detect decimal, hex, or octal IPv4 literal obfuscation forms."""
    clean = hostname.strip("[]")
    if clean.isdigit():
        try:
            value = int(clean, 10)
            if 0 <= value <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(value))
        except ValueError:
            pass
    if clean.lower().startswith("0x"):
        try:
            value = int(clean, 16)
            if 0 <= value <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(value))
        except ValueError:
            pass
    parts = clean.split(".")
    if len(parts) == 4 and all(p for p in parts):
        parsed: list[int] = []
        has_non_decimal = False
        for part in parts:
            try:
                if part.lower().startswith("0x"):
                    has_non_decimal = True
                    val = int(part, 16)
                elif len(part) > 1 and part.startswith("0") and all(ch in "01234567" for ch in part):
                    has_non_decimal = True
                    val = int(part, 8)
                else:
                    val = int(part, 10)
                if not (0 <= val <= 255):
                    return None
                parsed.append(val)
            except ValueError:
                return None
        if has_non_decimal:
            return ".".join(str(x) for x in parsed)
    return None


def validate_hostname_syntax(url: str) -> tuple[str, int]:
    """Validate URL scheme, hostname presence, and block localhost/internal suffixes."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SsrfBlockedError(f"Unsupported URL scheme '{scheme or 'none'}' blocked.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SsrfBlockedError("URL has no valid hostname.")

    if "\\" in parsed.netloc or any(ord(ch) < 32 for ch in url):
        raise SsrfBlockedError("Malformed authority characters blocked.")

    if hostname in _BLOCKED_HOSTNAMES or any(hostname.endswith(sfx) for sfx in _BLOCKED_SUFFIXES):
        raise SsrfBlockedError(f"Internal hostname '{hostname}' blocked by SSRF policy.")

    obfuscated_ip = _detect_obfuscated_ip_literal(hostname)
    if obfuscated_ip is not None:
        ok, reason = is_ip_address_public(obfuscated_ip)
        if not ok:
            raise SsrfBlockedError(
                f"Obfuscated IP literal '{hostname}' -> {reason}",
                resolved_ip=obfuscated_ip,
            )

    try:
        direct_ip = ipaddress.ip_address(hostname)
    except ValueError:
        direct_ip = None

    if direct_ip is not None:
        ok, reason = is_ip_address_public(str(direct_ip))
        if not ok:
            raise SsrfBlockedError(reason or "Non-public IP blocked.", resolved_ip=str(direct_ip))

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SsrfBlockedError("Invalid port number in URL.") from exc

    return hostname, port


async def resolve_and_validate_target(url: str) -> ValidatedTarget:
    """Resolve DNS for a URL and ensure every returned IP address is public."""
    hostname, port = validate_hostname_syntax(url)

    try:
        ipaddress.ip_address(hostname)
        return ValidatedTarget(url=url, hostname=hostname, port=port, resolved_ips=[hostname])
    except ValueError:
        pass

    loop = asyncio.get_running_loop()
    try:
        addr_info = await asyncio.wait_for(
            loop.getaddrinfo(hostname, port, type=socket.SOCK_STREAM),
            timeout=3.0,
        )
    except (OSError, TimeoutError) as exc:
        raise ConnectionError(f"DNS resolution unavailable for '{hostname}': {exc}") from exc

    resolved_ips: list[str] = []
    for entry in addr_info:
        sockaddr = entry[4]
        ip_str = str(sockaddr[0])
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)
        ok, reason = is_ip_address_public(ip_str)
        if not ok:
            raise SsrfBlockedError(
                reason or f"Resolved to non-public IP {ip_str}",
                resolved_ip=ip_str,
            )

    if not resolved_ips:
        raise ConnectionError(f"DNS returned no addresses for '{hostname}'.")

    return ValidatedTarget(url=url, hostname=hostname, port=port, resolved_ips=resolved_ips)
