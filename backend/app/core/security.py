"""
Security utilities for Deception Scan:
- Strict SSRF protection for any server-side passive DNS/TLS lookups
- Blocking loopback, private, link-local, multicast, reserved, and unspecified IPs
- In-memory sliding-window rate limiter per client IP
"""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
from collections import defaultdict, deque
from typing import Callable

from fastapi import HTTPException, Request, status

BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata.goog",
    }
)


def is_blocked_ip(ip_str: str) -> bool:
    """Return True if the IP is loopback, private, link-local, multicast, reserved, or unspecified."""
    try:
        addr = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return True
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or getattr(addr, "is_site_local", False)
    )


def is_blocked_hostname_literal(hostname: str) -> bool:
    """Fast check without DNS resolution: block localhost names and private/reserved IP literals."""
    if not hostname:
        return True
    host = hostname.lower().strip().strip("[]").rstrip(".")
    if host in BLOCKED_HOSTNAMES or host.endswith(".localhost") or host.endswith(".local"):
        return True
    # Direct IP literal (standard or decimal single-int)
    try:
        ipaddress.ip_address(host)
        return is_blocked_ip(host)
    except ValueError:
        if host.isdigit() and 0 < len(host) <= 10:
            try:
                val = int(host)
                if 0 <= val <= 0xFFFFFFFF:
                    return is_blocked_ip(str(ipaddress.IPv4Address(val)))
            except ValueError:
                return True
    return False


def resolve_public_ips(hostname: str, port: int = 443) -> tuple[list[str], str | None]:
    """
    Resolve hostname and validate EVERY returned IP is globally routable.
    Returns (public_ips, block_reason). If any resolved IP is blocked, returns ([], reason).
    """
    if is_blocked_hostname_literal(hostname):
        return [], "Hostname is a local, private, or reserved address and cannot be queried."

    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return [], "DNS resolution failed or host does not exist."
    except Exception:
        return [], "DNS lookup unavailable."

    public_ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        ip_str = info[4][0]
        if is_blocked_ip(ip_str):
            return [], f"Resolved IP address falls in a blocked private/reserved range."
        if ip_str not in seen:
            seen.add(ip_str)
            public_ips.append(ip_str)

    if not public_ips:
        return [], "No routable public IP addresses found."
    return public_ips, None


class SlidingWindowRateLimiter:
    """Simple thread-safe sliding-window rate limiter keyed by client identifier."""

    def __init__(self, max_requests: int = 30, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - bucket[0])))
                return False, retry_after
            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


def make_rate_limit_dependency(limiter: SlidingWindowRateLimiter) -> Callable[[Request], None]:
    def _check(request: Request) -> None:
        client_ip = request.client.host if request.client else "unknown"
        allowed, retry_after = limiter.allow(client_ip)
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please wait before submitting more scans.",
                headers={"Retry-After": str(retry_after)},
            )

    return _check
