"""Pure lexical and structural URL parsing and feature extraction (shared with Phase 6 ML)."""

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import SplitResult, unquote, urlsplit, urlunsplit

from app.core.exceptions import BadRequestError
from app.schemas.url_analysis import UrlLexicalFeatures

_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")

_MULTIPART_TLDS = {
    "co.uk",
    "org.uk",
    "gov.uk",
    "ac.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.in",
    "net.in",
    "org.in",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.br",
    "com.mx",
    "co.za",
    "com.sg",
    "co.nz",
}

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
    "lnkd.in",
    "s.id",
    "v.gd",
}

SUSPICIOUS_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "zip",
    "mov",
    "click",
    "work",
    "support",
    "icu",
    "buzz",
    "cfd",
    "sbs",
    "rest",
    "monster",
}

PHISHING_KEYWORDS = {
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "confirm",
    "password",
    "passwd",
    "credential",
    "banking",
    "wallet",
    "suspend",
    "suspended",
    "locked",
    "urgent",
    "invoice",
    "billing",
    "oauth",
    "webscr",
    "recover",
    "mfa",
    "2fa",
}

PROTECTED_BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "office365.com"},
    "office365": {"office.com", "office365.com", "microsoft.com"},
    "onedrive": {"onedrive.live.com", "microsoft.com", "live.com"},
    "apple": {"apple.com", "icloud.com"},
    "google": {"google.com", "accounts.google.com", "gmail.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "aws.amazon.com"},
    "netflix": {"netflix.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "dropbox": {"dropbox.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "usps": {"usps.com"},
}

EXECUTABLE_EXTENSIONS = (
    ".exe",
    ".msi",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".jse",
    ".scr",
    ".pif",
    ".hta",
    ".apk",
    ".dmg",
    ".iso",
    ".jar",
    ".dll",
)


@dataclass(slots=True)
class ParsedUrlContext:
    submitted_url: str
    normalized_url: str
    scheme: str
    hostname: str
    registered_domain: str
    port: int | None
    path: str
    query: str
    tld: str
    scheme_was_missing: bool
    features: UrlLexicalFeatures


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(
        -sum((count / length) * math.log2(count / length) for count in counts.values()),
        3,
    )


def extract_registered_domain(hostname: str) -> tuple[str, str, int]:
    """Return (registered_domain, tld, subdomain_count) without external DNS calls."""
    clean = hostname.strip(".").lower()
    try:
        ipaddress.ip_address(clean.strip("[]"))
        return clean, "", 0
    except ValueError:
        pass

    labels = [lbl for lbl in clean.split(".") if lbl]
    if len(labels) <= 1:
        return clean, "", 0

    last_two = ".".join(labels[-2:])
    if len(labels) >= 3 and last_two in _MULTIPART_TLDS:
        reg_domain = ".".join(labels[-3:])
        tld = last_two
        subdomain_count = len(labels) - 3
    else:
        reg_domain = last_two
        tld = labels[-1]
        subdomain_count = len(labels) - 2

    return reg_domain, tld, max(0, subdomain_count)


def _normalize_homoglyphs(text: str) -> str:
    """Normalize common leetspeak/homoglyph substitutions for brand spoof detection."""
    return (
        text.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("7", "t")
        .replace("rn", "m")
    )


def normalize_and_parse_url(raw_url: str) -> ParsedUrlContext:
    """Validate syntax, canonicalize URL, and extract lexical/structural features."""
    trimmed = raw_url.strip()
    if not trimmed:
        raise BadRequestError("URL cannot be empty.")
    if len(trimmed) > 2048:
        raise BadRequestError("URL exceeds maximum allowed length of 2048 characters.")
    if any(ch.isspace() or ord(ch) < 32 for ch in trimmed):
        raise BadRequestError("URL contains whitespace or invalid control characters.")

    scheme_match = _SCHEME_RE.match(trimmed)
    scheme_was_missing = False
    candidate = trimmed
    if scheme_match:
        declared_scheme = scheme_match.group(1).lower()
        if declared_scheme not in {"http", "https"}:
            raise BadRequestError(
                f"Unsupported URL scheme '{declared_scheme}'. Only http and https are analyzed."
            )
    else:
        scheme_was_missing = True
        candidate = f"http://{trimmed}"

    try:
        split: SplitResult = urlsplit(candidate)
    except ValueError as exc:
        raise BadRequestError("Malformed URL could not be parsed.") from exc

    if "\\" in split.netloc:
        raise BadRequestError("Malformed URL authority contains invalid backslash characters.")

    raw_host = (split.hostname or "").strip().lower().rstrip(".")
    if not raw_host:
        raise BadRequestError("URL must include a valid domain name or IP host.")

    try:
        ascii_host = raw_host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise BadRequestError("URL hostname contains invalid internationalized labels.") from exc

    try:
        port = split.port
    except ValueError as exc:
        raise BadRequestError("URL contains an invalid port number.") from exc

    scheme = split.scheme.lower()
    netloc = ascii_host
    if ":" in ascii_host and not ascii_host.startswith("["):
        netloc = f"[{ascii_host}]"
    if split.username or split.password:
        creds = split.username or ""
        if split.password:
            creds = f"{creds}:{split.password}"
        netloc = f"{creds}@{netloc}"
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{netloc}:{port}"

    normalized_path = split.path or "/"
    normalized_url = urlunsplit((scheme, netloc, normalized_path, split.query, ""))

    registered_domain, tld, subdomain_count = extract_registered_domain(ascii_host)
    has_https = scheme == "https"

    # IP literal detection (including obfuscated integer/hex/octal IPv4 forms)
    has_ip_literal = False
    try:
        ipaddress.ip_address(ascii_host.strip("[]"))
        has_ip_literal = True
    except ValueError:
        if ascii_host.isdigit() or ascii_host.startswith("0x"):
            has_ip_literal = True
        else:
            parts = ascii_host.split(".")
            if len(parts) == 4 and all(
                p.isdigit() or p.startswith("0x") for p in parts if p
            ):
                has_ip_literal = True

    has_punycode = "xn--" in ascii_host
    has_userinfo = bool(split.username or split.password or "@" in split.netloc)
    has_non_standard_port = port is not None and port not in {80, 443}
    is_shortener = registered_domain in SHORTENER_DOMAINS or ascii_host in SHORTENER_DOMAINS
    has_suspicious_tld = tld in SUSPICIOUS_TLDS

    lower_path = unquote(normalized_path).lower()
    has_executable_extension = any(lower_path.endswith(ext) for ext in EXECUTABLE_EXTENSIONS)

    searchable = f"{ascii_host} {unquote(normalized_path)} {unquote(split.query)}".lower()
    tokens = set(re.findall(r"[a-z0-9-]+", searchable))
    phishing_hits = sorted(
        kw for kw in PHISHING_KEYWORDS if kw in tokens or (len(kw) >= 5 and kw in searchable)
    )

    normalized_searchable = _normalize_homoglyphs(searchable)
    brand_hits: list[str] = []
    for brand, official_domains in PROTECTED_BRANDS.items():
        if registered_domain in official_domains:
            continue
        if brand in searchable or brand in normalized_searchable:
            brand_hits.append(brand)

    special_chars = sum(1 for ch in normalized_url if ch in "@!$*+=~%?;")
    digits = sum(1 for ch in normalized_url if ch.isdigit())
    hyphens = ascii_host.count("-")

    features = UrlLexicalFeatures(
        url_length=len(normalized_url),
        host_length=len(ascii_host),
        path_length=len(normalized_path),
        query_length=len(split.query),
        subdomain_count=subdomain_count,
        hyphen_count=hyphens,
        digit_count=digits,
        special_char_count=special_chars,
        domain_entropy=shannon_entropy(registered_domain.replace(".", "")),
        path_entropy=shannon_entropy(f"{normalized_path}{split.query}"),
        has_https=has_https,
        has_ip_literal=has_ip_literal,
        has_punycode=has_punycode,
        has_userinfo=has_userinfo,
        has_non_standard_port=has_non_standard_port,
        is_shortener=is_shortener,
        has_suspicious_tld=has_suspicious_tld,
        has_executable_extension=has_executable_extension,
        phishing_keyword_hits=phishing_hits,
        brand_impersonation_hits=sorted(brand_hits),
    )

    return ParsedUrlContext(
        submitted_url=raw_url,
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=ascii_host,
        registered_domain=registered_domain,
        port=port,
        path=normalized_path,
        query=split.query,
        tld=tld,
        scheme_was_missing=scheme_was_missing,
        features=features,
    )


URL_ML_FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "subdomain_count",
    "hyphen_count",
    "digit_count",
    "special_char_count",
    "domain_entropy",
    "path_entropy",
    "has_https",
    "has_ip_literal",
    "has_punycode",
    "has_userinfo",
    "has_non_standard_port",
    "is_shortener",
    "has_suspicious_tld",
    "has_executable_extension",
    "phishing_keyword_count",
    "brand_impersonation_count",
)


def extract_url_ml_feature_vector(features: UrlLexicalFeatures) -> list[float]:
    """Convert UrlLexicalFeatures into the ordered numeric vector expected by the XGBoost model."""
    return [
        float(features.url_length),
        float(features.host_length),
        float(features.path_length),
        float(features.query_length),
        float(features.subdomain_count),
        float(features.hyphen_count),
        float(features.digit_count),
        float(features.special_char_count),
        float(features.domain_entropy),
        float(features.path_entropy),
        float(int(features.has_https)),
        float(int(features.has_ip_literal)),
        float(int(features.has_punycode)),
        float(int(features.has_userinfo)),
        float(int(features.has_non_standard_port)),
        float(int(features.is_shortener)),
        float(int(features.has_suspicious_tld)),
        float(int(features.has_executable_extension)),
        float(len(features.phishing_keyword_hits)),
        float(len(features.brand_impersonation_hits)),
    ]
