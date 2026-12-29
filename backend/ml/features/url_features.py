"""
Shared URL lexical & structural feature extractor for Deception Scan.

This module is imported by BOTH offline ML training/evaluation and the live
FastAPI inference pipeline so that training and serving see identical features.

All features are strictly lexical/structural (computed purely from the URL
string without making any network requests). They are signals, NOT proof that
a site is malicious or safe.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Any
from urllib.parse import parse_qsl, urlsplit

try:
    import tldextract

    _TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
except Exception:  # pragma: no cover - fallback if tldextract unavailable
    _TLD_EXTRACTOR = None

# Known public URL shorteners (lower-case hostnames)
URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "adf.ly",
        "bit.do",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "tiny.cc",
        "rebrand.ly",
        "s.id",
        "soo.gd",
        "clck.ru",
        "v.gd",
        "shorte.st",
        "bl.ink",
    }
)

# Common phishing-adjacent lexical tokens (signals only, never proof)
SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "account",
    "update",
    "secure",
    "security",
    "confirm",
    "banking",
    "bank",
    "paypal",
    "apple",
    "microsoft",
    "amazon",
    "netflix",
    "wallet",
    "crypto",
    "password",
    "credential",
    "suspend",
    "suspended",
    "recover",
    "recovery",
    "webscr",
    "auth",
    "oauth",
    "billing",
    "invoice",
    "urgent",
    "unlock",
    "alert",
    "support",
    "reset",
    "free",
    "gift",
    "bonus",
    "prize",
)

# TLDs frequently seen in abuse reports (used purely as a weak statistical signal)
RISKY_TLDS: frozenset[str] = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "xyz",
        "top",
        "club",
        "work",
        "click",
        "link",
        "zip",
        "mov",
        "buzz",
        "rest",
        "icu",
        "sbs",
        "cyou",
        "cfd",
        "cam",
        "support",
        "monster",
        "loan",
        "download",
        "racing",
        "stream",
    }
)

_SPECIAL_CHARS = re.compile(r"[^a-zA-Z0-9.\-]")
_DOUBLE_SLASH_IN_PATH = re.compile(r"//+")
_REPEATED_CHARS = re.compile(r"(.)\1{3,}")
_HEX_ENCODING = re.compile(r"%[0-9a-fA-F]{2}")
_CONSECUTIVE_DIGITS = re.compile(r"\d+")
_MULTI_PART_HOST_LABEL = re.compile(r"^[a-z0-9-]+$")

FEATURE_DESCRIPTIONS: dict[str, str] = {
    "url_length": "Total character length of the normalized URL",
    "hostname_length": "Character length of the hostname/domain",
    "path_length": "Character length of the URL path",
    "query_length": "Character length of the query string",
    "num_dots": "Total number of dots (.) in the URL",
    "num_hyphens": "Total number of hyphens (-) in the URL",
    "num_hostname_hyphens": "Number of hyphens (-) in the hostname",
    "num_digits": "Total count of numeric digits in the URL",
    "digit_ratio": "Fraction of URL characters that are digits",
    "num_hostname_digits": "Number of numeric digits in the hostname",
    "num_special_chars": "Count of special/punctuation characters outside letters, digits, dots, and hyphens",
    "num_subdomains": "Number of subdomain labels before the registered domain",
    "num_path_segments": "Number of non-empty path segments",
    "query_param_count": "Number of query string parameters",
    "has_ip_address": "1 if the hostname is an IPv4/IPv6 literal instead of a domain name",
    "uses_https": "1 if the URL uses the HTTPS scheme",
    "has_at_symbol": "1 if the URL contains an '@' symbol (often used to mask destination hosts)",
    "has_double_slash_path": "1 if the path contains '//' (possible redirect pattern)",
    "has_punycode": "1 if the hostname uses 'xn--' punycode encoding (IDN homograph risk)",
    "is_shortener": "1 if the hostname matches a known URL shortening service",
    "has_non_standard_port": "1 if an explicit non-default port is specified",
    "suspicious_keyword_count": "Count of phishing-adjacent keywords in the hostname/path/query",
    "has_suspicious_keyword_in_host": "1 if a phishing-adjacent keyword appears in the hostname",
    "url_entropy": "Shannon entropy of the URL string (higher indicates randomness/obfuscation)",
    "hostname_entropy": "Shannon entropy of the hostname string",
    "has_risky_tld": "1 if the top-level domain is frequently observed in abuse reports",
    "has_hex_encoding": "Number of percent-encoded (%XX) sequences in the URL",
    "has_repeated_chars": "1 if the hostname has 4+ identical consecutive characters",
    "longest_token_length": "Length of the longest alphanumeric token in the URL",
    "subdomain_to_host_ratio": "Ratio of subdomain length to total hostname length",
    "has_http_in_path_or_query": "1 if 'http' appears inside the path or query string",
    "tld_length": "Character length of the top-level domain suffix",
}

FEATURE_NAMES: list[str] = list(FEATURE_DESCRIPTIONS.keys())


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_ip_literal(hostname: str) -> bool:
    if not hostname:
        return False
    clean = hostname.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        # Also detect obfuscated decimal/hex single-integer IPv4 hosts like http://3232235777
        if clean.isdigit() and 0 < len(clean) <= 10:
            try:
                val = int(clean)
                return 0 <= val <= 0xFFFFFFFF
            except ValueError:
                return False
        return False


def normalize_url(raw_url: str) -> str:
    """
    Normalize a URL safely for consistent parsing and feature extraction.
    Does not perform DNS resolution or network calls.
    """
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a string.")
    url = raw_url.strip()
    if not url:
        raise ValueError("URL cannot be empty.")
    if any(ch in url for ch in ("\r", "\n", "\x00", "\t")):
        raise ValueError("URL contains invalid control characters.")
    if len(url) > 2048:
        raise ValueError("URL exceeds maximum allowed length (2048 characters).")

    # If scheme is missing (e.g., "example.com/login"), assume http:// for lexical parsing
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", url):
        url = f"http://{url}"

    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: '{scheme}'. Only http and https are allowed.")

    if not parts.hostname:
        raise ValueError("URL must contain a valid hostname.")

    hostname = parts.hostname.lower().rstrip(".")
    # Preserve userinfo if present (important signal for '@' obfuscation detection)
    userinfo = ""
    if "@" in parts.netloc:
        userinfo = parts.netloc.rsplit("@", 1)[0] + "@"

    port_str = ""
    try:
        if parts.port is not None:
            if not ((scheme == "http" and parts.port == 80) or (scheme == "https" and parts.port == 443)):
                port_str = f":{parts.port}"
    except ValueError as exc:
        raise ValueError("URL contains an invalid port.") from exc

    # Bracket IPv6 literals
    formatted_host = f"[{hostname}]" if ":" in hostname else hostname
    netloc = f"{userinfo}{formatted_host}{port_str}"
    path = parts.path or ""
    query = parts.query or ""
    fragment = parts.fragment or ""

    # Strip a bare root trailing slash so "https://example.com/" and "https://example.com"
    # produce identical canonical features (avoids spurious path_length / special_char skew).
    if path == "/" and not query and not fragment:
        path = ""

    rebuilt = f"{scheme}://{netloc}{path}"
    if query:
        rebuilt += f"?{query}"
    if fragment:
        rebuilt += f"#{fragment}"
    return rebuilt


def _split_domain(hostname: str) -> tuple[str, str, str]:
    """Return (subdomain, domain, suffix) in lowercase."""
    if _is_ip_literal(hostname):
        return "", hostname, ""
    if _TLD_EXTRACTOR is not None:
        ext = _TLD_EXTRACTOR(hostname)
        return ext.subdomain.lower(), ext.domain.lower(), ext.suffix.lower()
    labels = hostname.split(".")
    if len(labels) <= 1:
        return "", hostname, ""
    if len(labels) == 2:
        return "", labels[0], labels[1]
    return ".".join(labels[:-2]), labels[-2], labels[-1]


def registered_domain_of(raw_url: str) -> str:
    """Return the registered domain (eTLD+1) for group-aware train/test splitting."""
    try:
        norm = normalize_url(raw_url)
    except ValueError:
        return ""
    host = (urlsplit(norm).hostname or "").lower().rstrip(".")
    if not host:
        return ""
    if _is_ip_literal(host):
        return host
    _, domain, suffix = _split_domain(host)
    if domain and suffix:
        return f"{domain}.{suffix}"
    return host


def extract_url_features(raw_url: str) -> dict[str, float]:
    """
    Extract the fixed ordered dictionary of lexical URL features.
    Returns float values for every key in FEATURE_NAMES.
    """
    url = normalize_url(raw_url)
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    hostname = (parts.hostname or "").lower().rstrip(".")
    path = parts.path or ""
    query = parts.query or ""
    lower_url = url.lower()

    subdomain, domain, suffix = _split_domain(hostname)
    sub_labels = [s for s in subdomain.split(".") if s] if subdomain else []
    path_segments = [seg for seg in path.split("/") if seg]
    query_params = parse_qsl(query, keep_blank_values=True) if query else []

    url_len = len(url)
    host_len = len(hostname)
    digits_total = sum(ch.isdigit() for ch in url)
    digits_host = sum(ch.isdigit() for ch in hostname)

    has_ip = 1.0 if _is_ip_literal(hostname) else 0.0
    uses_https = 1.0 if scheme == "https" else 0.0
    has_at = 1.0 if "@" in url else 0.0
    has_double_slash_path = 1.0 if _DOUBLE_SLASH_IN_PATH.search(path) else 0.0
    has_punycode = 1.0 if "xn--" in hostname else 0.0
    is_shortener = 1.0 if hostname in URL_SHORTENERS or f"{domain}.{suffix}" in URL_SHORTENERS else 0.0

    explicit_port = parts.port is not None
    non_std_port = 1.0 if explicit_port else 0.0

    # Keyword signals
    rest_text = f"{hostname}{path}?{query}".lower()
    kw_count = float(sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in rest_text))
    kw_in_host = 1.0 if any(kw in hostname for kw in SUSPICIOUS_KEYWORDS) else 0.0

    # TLD signal (handle multi-part suffixes like co.uk by checking final label)
    tld_final = suffix.split(".")[-1] if suffix else ""
    has_risky_tld = 1.0 if tld_final in RISKY_TLDS else 0.0

    tokens = [t for t in re.split(r"[^a-zA-Z0-9]+", url) if t]
    longest_token = float(max((len(t) for t in tokens), default=0))

    features: dict[str, float] = {
        "url_length": float(url_len),
        "hostname_length": float(host_len),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "num_dots": float(url.count(".")),
        "num_hyphens": float(url.count("-")),
        "num_hostname_hyphens": float(hostname.count("-")),
        "num_digits": float(digits_total),
        "digit_ratio": round(digits_total / max(url_len, 1), 6),
        "num_hostname_digits": float(digits_host),
        "num_special_chars": float(len(_SPECIAL_CHARS.findall(url))),
        "num_subdomains": float(len(sub_labels)),
        "num_path_segments": float(len(path_segments)),
        "query_param_count": float(len(query_params)),
        "has_ip_address": has_ip,
        "uses_https": uses_https,
        "has_at_symbol": has_at,
        "has_double_slash_path": has_double_slash_path,
        "has_punycode": has_punycode,
        "is_shortener": is_shortener,
        "has_non_standard_port": non_std_port,
        "suspicious_keyword_count": kw_count,
        "has_suspicious_keyword_in_host": kw_in_host,
        "url_entropy": round(_shannon_entropy(url), 6),
        "hostname_entropy": round(_shannon_entropy(hostname), 6),
        "has_risky_tld": has_risky_tld,
        "has_hex_encoding": float(len(_HEX_ENCODING.findall(url))),
        "has_repeated_chars": 1.0 if _REPEATED_CHARS.search(hostname) else 0.0,
        "longest_token_length": longest_token,
        "subdomain_to_host_ratio": round(len(subdomain) / max(host_len, 1), 6),
        "has_http_in_path_or_query": 1.0 if "http" in f"{path}{query}".lower() else 0.0,
        "tld_length": float(len(suffix)),
    }

    # Guarantee exact canonical ordering and no NaN/Inf
    ordered: dict[str, float] = {}
    for name in FEATURE_NAMES:
        val = float(features[name])
        ordered[name] = 0.0 if (math.isnan(val) or math.isinf(val)) else val
    return ordered


def extract_url_features_batch(urls: list[str]) -> list[dict[str, float]]:
    return [extract_url_features(u) for u in urls]
