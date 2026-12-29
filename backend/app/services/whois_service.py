"""
Domain Age & Registration Lookup via ICANN-standard RDAP (free, no API key required).

Queries https://rdap.org/domain/{registered_domain}, which redirects to the
authoritative registry RDAP server (e.g., Verisign, NIXI, PIR). Includes
in-memory TTL caching, strict timeouts, and honest 'unavailable' degradation.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone

import httpx

from app.core.security import is_blocked_hostname_literal
from app.schemas.scan import WhoisInfoSchema

_CACHE: dict[str, tuple[float, WhoisInfoSchema]] = {}
_CACHE_LOCK = threading.Lock()
_CACHE_TTL_SECONDS = 3600  # 1 hour


def _parse_iso_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        normalized = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _extract_registrar(data: dict) -> str | None:
    for entity in data.get("entities", []) or []:
        roles = [r.lower() for r in (entity.get("roles") or [])]
        if "registrar" in roles:
            vcard = entity.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
                for entry in vcard[1]:
                    if isinstance(entry, list) and len(entry) >= 4 and entry[0] == "fn":
                        return str(entry[3]).strip()
            handle = entity.get("handle")
            if handle:
                return str(handle)
    return None


def lookup_domain_age_rdap(registered_domain: str, timeout: float = 5.0) -> WhoisInfoSchema:
    domain = (registered_domain or "").lower().strip().rstrip(".")
    if not domain or "." not in domain or is_blocked_hostname_literal(domain):
        return WhoisInfoSchema(
            domain=domain,
            status="unavailable",
            source="rdap.org",
            notes=["RDAP domain age lookup skipped for local/invalid/IP address."],
        )

    now_mono = time.monotonic()
    with _CACHE_LOCK:
        cached = _CACHE.get(domain)
        if cached and (now_mono - cached[0]) < _CACHE_TTL_SECONDS:
            return cached[1].model_copy(deep=True)

    url = f"https://rdap.org/domain/{domain}"
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True, max_redirects=4) as client:
            resp = client.get(url, headers={"Accept": "application/rdap+json, application/json"})
        if resp.status_code == 404:
            result = WhoisInfoSchema(
                domain=domain,
                status="unavailable",
                source="rdap.org",
                notes=["Domain not found in RDAP registry response."],
            )
            return result
        if resp.status_code != 200:
            return WhoisInfoSchema(
                domain=domain,
                status="unavailable",
                source="rdap.org",
                notes=[f"RDAP registry returned HTTP {resp.status_code}."],
            )

        data = resp.json()
        created_dt: datetime | None = None
        updated_dt: datetime | None = None
        expires_dt: datetime | None = None

        for ev in data.get("events", []) or []:
            action = str(ev.get("eventAction", "")).lower()
            dt = _parse_iso_datetime(ev.get("eventDate"))
            if not dt:
                continue
            if action == "registration":
                created_dt = dt
            elif action in {"last changed", "last update of rdap database"}:
                updated_dt = dt
            elif action == "expiration":
                expires_dt = dt

        age_days: int | None = None
        notes: list[str] = []
        if created_dt:
            age_days = max(0, (datetime.now(timezone.utc) - created_dt).days)
            if age_days < 30:
                notes.append(f"Very newly registered domain ({age_days} days old) — strong phishing/scam caution.")
            elif age_days < 180:
                notes.append(f"Relatively young domain ({age_days} days old) — verify legitimacy independently.")
            elif age_days >= 365:
                notes.append(f"Established domain age ({age_days // 365}+ year(s) registered).")

        registrar = _extract_registrar(data)
        statuses = [str(s) for s in (data.get("status") or [])][:5]

        result = WhoisInfoSchema(
            domain=domain,
            status="available",
            created_date=created_dt.isoformat() if created_dt else None,
            updated_date=updated_dt.isoformat() if updated_dt else None,
            expires_date=expires_dt.isoformat() if expires_dt else None,
            domain_age_days=age_days,
            registrar=registrar,
            registration_statuses=statuses,
            source="rdap.org (ICANN RDAP)",
            notes=notes,
        )
        with _CACHE_LOCK:
            if len(_CACHE) > 512:
                _CACHE.clear()
            _CACHE[domain] = (now_mono, result)
        return result
    except httpx.TimeoutException:
        return WhoisInfoSchema(
            domain=domain,
            status="unavailable",
            source="rdap.org",
            notes=["RDAP domain age lookup timed out (not counted as safe)."],
        )
    except Exception:
        return WhoisInfoSchema(
            domain=domain,
            status="unavailable",
            source="rdap.org",
            notes=["RDAP domain age lookup unavailable for this domain extension."],
        )
