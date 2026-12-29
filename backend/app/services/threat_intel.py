"""
Modular Threat Intelligence service for Deception Scan.

Supports pluggable providers:
  - Google Safe Browsing API v4 (optional, requires GOOGLE_SAFE_BROWSING_API_KEY)
  - PhishTank API (optional, requires PHISHTANK_API_KEY)

Design rules:
  1. Never expose API keys to frontend or logs.
  2. Cache lookups in-memory with bounded TTL to respect rate limits.
  3. Distinguish 'match', 'clean', 'unavailable', and 'error' honestly.
  4. A failed or unconfigured lookup is NEVER interpreted as proof that a URL is safe.
"""

from __future__ import annotations

import threading
import time
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any

import httpx

from app.core.config import get_settings
from app.schemas.scan import ThreatIntelResultSchema


class ThreatIntelProvider(ABC):
    name: str

    @abstractmethod
    def is_configured(self) -> bool: ...

    @abstractmethod
    def check_url(self, url: str, timeout: float) -> ThreatIntelResultSchema: ...


class GoogleSafeBrowsingProvider(ThreatIntelProvider):
    name = "google_safe_browsing"

    def __init__(self, api_key: str) -> None:
        self._api_key = api_key.strip()

    def is_configured(self) -> bool:
        return bool(self._api_key)

    def check_url(self, url: str, timeout: float) -> ThreatIntelResultSchema:
        now = datetime.now(timezone.utc)
        if not self.is_configured():
            return ThreatIntelResultSchema(
                provider=self.name,
                match_status="unavailable",
                detail="API key not configured (set GOOGLE_SAFE_BROWSING_API_KEY in backend .env).",
                checked_at=now,
                metadata={"configured": False},
            )

        endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        payload = {
            "client": {"clientId": "deception-scan", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        try:
            with httpx.Client(timeout=timeout) as client:
                resp = client.post(endpoint, params={"key": self._api_key}, json=payload)
            if resp.status_code == 429:
                return ThreatIntelResultSchema(
                    provider=self.name,
                    match_status="error",
                    detail="Rate limit reached on Google Safe Browsing API.",
                    checked_at=now,
                    metadata={"http_status": 429},
                )
            if resp.status_code != 200:
                return ThreatIntelResultSchema(
                    provider=self.name,
                    match_status="error",
                    detail=f"Lookup returned HTTP {resp.status_code}.",
                    checked_at=now,
                    metadata={"http_status": resp.status_code},
                )
            data = resp.json()
            matches = data.get("matches", [])
            if matches:
                threat_types = sorted({m.get("threatType", "UNKNOWN") for m in matches})
                return ThreatIntelResultSchema(
                    provider=self.name,
                    match_status="match",
                    detail=f"Flagged by Google Safe Browsing: {', '.join(threat_types)}.",
                    checked_at=now,
                    metadata={"threat_types": threat_types, "match_count": len(matches)},
                )
            return ThreatIntelResultSchema(
                provider=self.name,
                match_status="clean",
                detail="No current match reported by Google Safe Browsing (not a guarantee of safety).",
                checked_at=now,
                metadata={"match_count": 0},
            )
        except httpx.TimeoutException:
            return ThreatIntelResultSchema(
                provider=self.name,
                match_status="error",
                detail="Google Safe Browsing lookup timed out.",
                checked_at=now,
                metadata={},
            )
        except Exception:
            return ThreatIntelResultSchema(
                provider=self.name,
                match_status="error",
                detail="Google Safe Browsing lookup failed.",
                checked_at=now,
                metadata={},
            )


class PhishTankProvider(ThreatIntelProvider):
    name = "phishtank"

    def __init__(self, api_key: str) -> None:
        self._api_key = api_key.strip()

    def is_configured(self) -> bool:
        return bool(self._api_key)

    def check_url(self, url: str, timeout: float) -> ThreatIntelResultSchema:
        now = datetime.now(timezone.utc)
        if not self.is_configured():
            return ThreatIntelResultSchema(
                provider=self.name,
                match_status="unavailable",
                detail="API key not configured (set PHISHTANK_API_KEY in backend .env).",
                checked_at=now,
                metadata={"configured": False},
            )

        endpoint = "https://checkurl.phishtank.com/checkurl/"
        form_data = {"url": url, "format": "json", "app_key": self._api_key}
        headers = {"User-Agent": "phishtank/deception-scan"}
        try:
            with httpx.Client(timeout=timeout) as client:
                resp = client.post(endpoint, data=form_data, headers=headers)
            if resp.status_code == 429:
                return ThreatIntelResultSchema(
                    provider=self.name,
                    match_status="error",
                    detail="PhishTank rate limit reached.",
                    checked_at=now,
                    metadata={"http_status": 429},
                )
            if resp.status_code != 200:
                return ThreatIntelResultSchema(
                    provider=self.name,
                    match_status="error",
                    detail=f"Lookup returned HTTP {resp.status_code}.",
                    checked_at=now,
                    metadata={"http_status": resp.status_code},
                )
            data = resp.json()
            results = data.get("results", {})
            if results.get("in_database") and results.get("valid"):
                return ThreatIntelResultSchema(
                    provider=self.name,
                    match_status="match",
                    detail="URL is listed as a verified phishing entry in PhishTank.",
                    checked_at=now,
                    metadata={
                        "phish_id": results.get("phish_id"),
                        "verified": bool(results.get("verified")),
                    },
                )
            return ThreatIntelResultSchema(
                provider=self.name,
                match_status="clean",
                detail="Not currently listed as a verified phishing URL in PhishTank (not a guarantee).",
                checked_at=now,
                metadata={"in_database": bool(results.get("in_database"))},
            )
        except httpx.TimeoutException:
            return ThreatIntelResultSchema(
                provider=self.name,
                match_status="error",
                detail="PhishTank lookup timed out.",
                checked_at=now,
                metadata={},
            )
        except Exception:
            return ThreatIntelResultSchema(
                provider=self.name,
                match_status="error",
                detail="PhishTank lookup failed.",
                checked_at=now,
                metadata={},
            )


class ThreatIntelService:
    def __init__(self, providers: list[ThreatIntelProvider] | None = None) -> None:
        settings = get_settings()
        self.timeout = settings.THREAT_INTEL_TIMEOUT_SECONDS
        self.cache_ttl = settings.THREAT_INTEL_CACHE_TTL_SECONDS
        self.providers = providers if providers is not None else [
            GoogleSafeBrowsingProvider(settings.GOOGLE_SAFE_BROWSING_API_KEY),
            PhishTankProvider(settings.PHISHTANK_API_KEY),
        ]
        self._cache: dict[str, tuple[float, list[ThreatIntelResultSchema]]] = {}
        self._lock = threading.Lock()

    def configured_provider_names(self) -> list[str]:
        return [p.name for p in self.providers if p.is_configured()]

    def check_url(self, url: str) -> list[ThreatIntelResultSchema]:
        now_mono = time.monotonic()
        with self._lock:
            cached = self._cache.get(url)
            if cached and (now_mono - cached[0]) < self.cache_ttl:
                return [item.model_copy(deep=True) for item in cached[1]]

        results = [p.check_url(url, timeout=self.timeout) for p in self.providers]
        # Only cache if at least one provider returned a definitive result
        if any(r.match_status in {"match", "clean"} for r in results):
            with self._lock:
                if len(self._cache) > 512:
                    self._cache.clear()
                self._cache[url] = (now_mono, results)
        return results
