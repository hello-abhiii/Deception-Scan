"""ML, API, Database, Threat Intel, and Security tests for Deception Scan."""

from __future__ import annotations

import os
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app.core.security import SlidingWindowRateLimiter, is_blocked_hostname_literal, is_blocked_ip
from app.database.base import Base
from app.database.session import build_engine, get_db
from app.main import create_app
from app.schemas.scan import ThreatIntelResultSchema
from app.services.ml_service import MLInferenceService
from app.services.threat_intel import ThreatIntelProvider, ThreatIntelService
from ml.features.url_features import FEATURE_NAMES, extract_url_features, normalize_url, registered_domain_of


# ---------------------------------------------------------------------------
# 1. ML Feature Extraction Tests
# ---------------------------------------------------------------------------

def test_normalize_url_valid_and_missing_scheme():
    assert normalize_url("example.com/login") == "http://example.com/login"
    assert normalize_url("  HTTPS://Example.COM:443/path?a=1  ") == "https://example.com/path?a=1"
    # Bare root trailing slash must normalize identically to prevent PhiUSIIL path_length skew
    assert normalize_url("https://www.amazon.in/") == "https://www.amazon.in"


def test_typosquat_and_official_brand_detection():
    from app.services.typosquat import analyze_brand_and_typosquat

    official = analyze_brand_and_typosquat("https://www.amazon.in")
    assert official.is_official_brand_domain is True
    assert official.risk_adjustment == 0

    homo = analyze_brand_and_typosquat("https://amaz0n.com/login")
    assert homo.impersonated_brand == "amazon"
    assert homo.attack_type == "homoglyph"
    assert homo.risk_adjustment >= 45

    rn = analyze_brand_and_typosquat("https://rnicrosoft.com/verify")
    assert rn.impersonated_brand == "microsoft"
    assert rn.risk_adjustment >= 45

    sub = analyze_brand_and_typosquat("https://paypal.security-update.com/login")
    assert sub.impersonated_brand == "paypal"
    assert sub.attack_type == "subdomain_impersonation"
    assert sub.risk_adjustment >= 40

    tld = analyze_brand_and_typosquat("https://amazon.xyz")
    assert tld.impersonated_brand == "amazon"
    assert tld.attack_type == "tld_mismatch"
    assert tld.risk_adjustment >= 40


def test_normalize_url_rejects_invalid_inputs():
    with pytest.raises(ValueError):
        normalize_url("")
    with pytest.raises(ValueError):
        normalize_url("ftp://example.com/file")
    with pytest.raises(ValueError):
        normalize_url("javascript:alert(1)")
    with pytest.raises(ValueError):
        normalize_url("https://example.com/" + "a" * 2100)
    with pytest.raises(ValueError):
        normalize_url("https://example.com/\r\ninjected")


def test_extract_url_features_canonical_keys_and_signals():
    feats = extract_url_features("http://192.168.1.5@secure-paypal-login.example.xyz:8080//verify?a=1&b=2")
    assert list(feats.keys()) == FEATURE_NAMES
    assert feats["has_at_symbol"] == 1.0
    assert feats["uses_https"] == 0.0
    assert feats["has_non_standard_port"] == 1.0
    assert feats["has_double_slash_path"] == 1.0
    assert feats["has_risky_tld"] == 1.0
    assert feats["suspicious_keyword_count"] >= 2.0
    assert feats["query_param_count"] == 2.0


def test_extract_url_features_ip_and_shortener():
    assert extract_url_features("http://8.8.8.8/login")["has_ip_address"] == 1.0
    assert extract_url_features("https://bit.ly/abc123")["is_shortener"] == 1.0
    assert registered_domain_of("https://sub.a.example.co.uk/test") == "example.co.uk"


def test_ml_service_prediction_format():
    svc = MLInferenceService()
    assert svc.is_available, "Trained phishing_model.joblib should exist after Phase 4."
    feats = extract_url_features("https://www.wikipedia.org/")
    prob, conf, contribs, method = svc.predict_with_explanations(feats)
    assert 0.0 <= prob <= 1.0
    assert 0.5 <= conf <= 1.0
    assert set(contribs.keys()) == set(FEATURE_NAMES)
    assert method in {"shap_tree_explainer", "feature_importance_deviation"}


# ---------------------------------------------------------------------------
# 2. SSRF & Security Tests
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "blocked_ip",
    ["127.0.0.1", "10.0.0.1", "172.16.0.5", "192.168.1.1", "169.254.169.254", "0.0.0.0", "::1"],
)
def test_ssrf_blocks_private_and_reserved_ips(blocked_ip: str):
    assert is_blocked_ip(blocked_ip) is True


@pytest.mark.parametrize(
    "blocked_host",
    ["localhost", "sub.localhost", "metadata.google.internal", "127.0.0.1", "2130706433", "printer.local"],
)
def test_ssrf_blocks_local_hostnames(blocked_host: str):
    assert is_blocked_hostname_literal(blocked_host) is True


def test_ssrf_allows_public_ip():
    assert is_blocked_ip("93.184.216.34") is False
    assert is_blocked_hostname_literal("example.com") is False


def test_rate_limiter_enforces_limit():
    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
    assert limiter.allow("client-a")[0] is True
    assert limiter.allow("client-a")[0] is True
    allowed, retry = limiter.allow("client-a")
    assert allowed is False
    assert retry >= 1
    assert limiter.allow("client-b")[0] is True


# ---------------------------------------------------------------------------
# 3. API & Database Persistence Tests
# ---------------------------------------------------------------------------

class _StubUnavailableProvider(ThreatIntelProvider):
    name = "stub_unavailable"

    def is_configured(self) -> bool:
        return False

    def check_url(self, url: str, timeout: float) -> ThreatIntelResultSchema:
        return ThreatIntelResultSchema(
            provider=self.name,
            match_status="unavailable",
            detail="Not configured in test.",
            checked_at=datetime.now(timezone.utc),
        )


@pytest.fixture()
def api_client(tmp_path):
    db_file = tmp_path / "test_deceptionscan.db"
    test_engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(bind=test_engine)

    from sqlalchemy.orm import sessionmaker
    TestingSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False, future=True)

    app = create_app()

    def _override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    with TestClient(app) as client:
        app.state.ti_service = ThreatIntelService(providers=[_StubUnavailableProvider()])
        yield client


def test_health_and_model_endpoints(api_client: TestClient):
    r = api_client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["model_available"] is True
    assert body["database_connected"] is True

    m = api_client.get("/api/model/info")
    assert m.status_code == 200
    assert m.json()["available"] is True

    p = api_client.get("/api/model/performance")
    assert p.status_code == 200
    assert "models" in p.json()


def test_scan_persist_history_stats_and_delete(api_client: TestClient):
    # Empty state first
    stats_empty = api_client.get("/api/dashboard/stats").json()
    assert stats_empty["total_scans"] == 0

    # Perform a scan (network checks skipped for deterministic offline test)
    resp = api_client.post("/api/scan", json={"url": "https://www.example.com/", "include_network_checks": False})
    assert resp.status_code == 201
    data = resp.json()
    assert data["classification"] in {"SAFE", "SUSPICIOUS", "PHISHING"}
    assert 0 <= data["risk_score"] <= 100
    assert 0.5 <= data["model_confidence"] <= 1.0
    assert data["threat_intel"][0]["match_status"] == "unavailable"
    assert "disclaimer" in data
    scan_id = data["id"]

    # Retrieve individual scan
    get_resp = api_client.get(f"/api/scans/{scan_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == scan_id

    # Scan history
    hist = api_client.get("/api/scans?page=1&page_size=10").json()
    assert hist["total"] == 1
    assert hist["items"][0]["id"] == scan_id

    # Dashboard stats updated from real DB
    stats = api_client.get("/api/dashboard/stats").json()
    assert stats["total_scans"] == 1

    # Delete single scan
    d = api_client.delete(f"/api/scans/{scan_id}")
    assert d.status_code == 200
    assert api_client.get(f"/api/scans/{scan_id}").status_code == 404


def test_scan_blocks_ssrf_network_inspection_and_rejects_malformed(api_client: TestClient):
    bad = api_client.post("/api/scan", json={"url": "javascript:alert(1)"})
    assert bad.status_code == 422

    # Localhost URL is still analyzed lexically, but passive network lookup MUST be blocked
    local_scan = api_client.post("/api/scan", json={"url": "http://127.0.0.1:8080/admin", "include_network_checks": True})
    assert local_scan.status_code == 201
    assert local_scan.json()["domain_info"]["dns_status"] == "blocked"
