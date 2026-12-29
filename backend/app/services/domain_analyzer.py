"""
Passive, SSRF-protected domain & TLS analyzer for Deception Scan.

Guarantees:
- Never fetches HTTP webpage content or executes scripts.
- Never follows redirects.
- Blocks localhost, loopback, private, link-local, multicast, and reserved IPs.
- Validates resolved IPs before initiating any TLS handshake.
- Enforces short timeouts and degrades honestly to 'unavailable' on failure.
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

import certifi

from app.core.config import get_settings
from app.core.security import is_blocked_hostname_literal, is_blocked_ip, resolve_public_ips
from app.schemas.scan import DomainInfoSchema
from ml.features.url_features import registered_domain_of

try:
    import dns.resolver

    HAS_DNSPYTHON = True
except ImportError:  # pragma: no cover
    HAS_DNSPYTHON = False


def _query_dns_records(hostname: str, timeout: float) -> dict[str, list[str]]:
    records: dict[str, list[str]] = {}
    if not HAS_DNSPYTHON:
        return records
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    for rtype in ("A", "AAAA", "MX", "NS"):
        try:
            answers = resolver.resolve(hostname, rtype)
            vals = [str(r).strip() for r in answers][:5]
            if vals:
                records[rtype] = vals
        except Exception:
            continue
    return records


def _inspect_tls(
    hostname: str, target_ip: str, port: int, timeout: float
) -> tuple[str, str | None, str | None, int | None, str | None]:
    """
    Open a minimal TLS handshake directly to the validated public IP (with SNI)
    to inspect the leaf certificate without making an HTTP request.
    """
    ctx = ssl.create_default_context(cafile=certifi.where())
    try:
        with socket.create_connection((target_ip, port), timeout=timeout) as raw_sock:
            raw_sock.settimeout(timeout)
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
                if not cert:
                    return "unavailable", None, None, None, "Server did not provide certificate details."

                issuer_parts = dict(x[0] for x in cert.get("issuer", ()))
                issuer = issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "Unknown"

                not_after_str = cert.get("notAfter")
                days_remaining: int | None = None
                iso_not_after: str | None = None
                if not_after_str:
                    exp_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc
                    )
                    iso_not_after = exp_dt.isoformat()
                    days_remaining = (exp_dt - datetime.now(timezone.utc)).days

                if days_remaining is not None and days_remaining < 0:
                    return "expired", issuer, iso_not_after, days_remaining, "TLS certificate has expired."
                return "valid", issuer, iso_not_after, days_remaining, None
    except ssl.SSLCertVerificationError:
        return "invalid", None, None, None, "TLS certificate failed trust verification."
    except Exception:
        return "unavailable", None, None, None, "Passive TLS handshake timed out or could not be completed."


def analyze_domain_passive(normalized_url: str, run_network_checks: bool = True) -> DomainInfoSchema:
    settings = get_settings()
    parts = urlsplit(normalized_url)
    hostname = (parts.hostname or "").lower().rstrip(".")
    scheme = parts.scheme.lower()
    reg_domain = registered_domain_of(normalized_url)
    notes: list[str] = []

    if is_blocked_hostname_literal(hostname):
        return DomainInfoSchema(
            hostname=hostname,
            registered_domain=reg_domain or hostname,
            dns_status="blocked",
            resolved_ips=[],
            dns_records={},
            tls_status="skipped",
            notes=["Network inspection blocked: hostname points to a local, private, or reserved address."],
        )

    if not run_network_checks or not settings.ENABLE_PASSIVE_DNS_LOOKUP:
        return DomainInfoSchema(
            hostname=hostname,
            registered_domain=reg_domain or hostname,
            dns_status="unavailable",
            tls_status="skipped",
            notes=["Passive network checks were skipped for this scan."],
        )

    port = parts.port or (443 if scheme == "https" else 80)
    public_ips, block_reason = resolve_public_ips(hostname, port=port)
    if not public_ips:
        status = "blocked" if block_reason and "blocked" in block_reason.lower() else "unavailable"
        if block_reason:
            notes.append(block_reason)
        return DomainInfoSchema(
            hostname=hostname,
            registered_domain=reg_domain or hostname,
            dns_status=status,
            resolved_ips=[],
            dns_records={},
            tls_status="skipped",
            notes=notes,
        )

    # Double-check all returned IPs
    safe_ips = [ip for ip in public_ips if not is_blocked_ip(ip)]
    dns_records = _query_dns_records(hostname, timeout=settings.NETWORK_TIMEOUT_SECONDS)

    tls_status = "skipped"
    tls_issuer: str | None = None
    tls_not_after: str | None = None
    tls_days: int | None = None

    if settings.ENABLE_TLS_INSPECTION and scheme == "https" and safe_ips:
        tls_status, tls_issuer, tls_not_after, tls_days, tls_note = _inspect_tls(
            hostname=hostname,
            target_ip=safe_ips[0],
            port=parts.port or 443,
            timeout=settings.NETWORK_TIMEOUT_SECONDS,
        )
        if tls_note:
            notes.append(tls_note)
    elif scheme != "https":
        tls_status = "unavailable"
        notes.append("URL uses HTTP (no TLS encryption).")

    return DomainInfoSchema(
        hostname=hostname,
        registered_domain=reg_domain or hostname,
        dns_status="resolved",
        resolved_ips=safe_ips[:5],
        dns_records=dns_records,
        tls_status=tls_status,
        tls_issuer=tls_issuer,
        tls_not_after=tls_not_after,
        tls_days_remaining=tls_days,
        notes=notes,
    )
