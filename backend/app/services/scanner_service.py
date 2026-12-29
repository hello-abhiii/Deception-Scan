"""
End-to-end URL scanning orchestrator for Deception Scan.

Combines:
  1. Safe URL normalization & validation
  2. Shared lexical feature extraction (identical to ML training)
  3. ML inference + SHAP / deviation explainability
  4. SSRF-protected passive DNS & TLS checks
  5. Modular threat intelligence lookups (honest unavailable/error states)
  6. Transparent 0-100 risk score aggregation & human-readable explanations
  7. SQLite/PostgreSQL persistence via SQLAlchemy
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.models.scan import ModelVersion, Scan, ScanFeature, ThreatIntelligenceResult
from app.schemas.scan import (
    DomainInfoSchema,
    FeatureContributionSchema,
    ScanResultSchema,
    ThreatIntelResultSchema,
)
from app.services.domain_analyzer import analyze_domain_passive
from app.services.ml_service import MLInferenceService, describe_feature
from app.services.threat_intel import ThreatIntelService
from ml.features.url_features import extract_url_features, normalize_url, registered_domain_of

CLASSIFICATION_LABELS = {
    "SAFE": "Likely Legitimate",
    "SUSPICIOUS": "Suspicious",
    "PHISHING": "Potential Phishing",
}

DISCLAIMER_TEXT = (
    "Automated risk assessment only — not a security guarantee. Machine learning and passive "
    "URL analysis can produce both false positives (flagging legitimate sites) and false negatives "
    "(missing compromised or newly registered phishing sites). Always verify sensitive links independently."
)

# Human-readable explanations keyed by feature when value/contribution raises risk
_RISK_PHRASES: dict[str, str] = {
    "url_length": "Unusually long URL structure",
    "hostname_length": "Long hostname that may mask the true domain",
    "path_length": "Extended URL path length",
    "query_length": "Long query string with many characters",
    "num_dots": "Elevated number of dots in the URL",
    "num_hyphens": "Multiple hyphens present in the URL",
    "num_hostname_hyphens": "Multiple hyphens in the hostname (common in brand lookalikes)",
    "num_digits": "High count of numeric digits in the URL",
    "digit_ratio": "High proportion of digits relative to URL length",
    "num_hostname_digits": "Numeric characters embedded inside the hostname",
    "num_special_chars": "Unusual concentration of special characters",
    "num_subdomains": "Multiple nested subdomains",
    "num_path_segments": "Deeply nested URL path structure",
    "query_param_count": "High number of query parameters",
    "has_ip_address": "Uses a raw IP address instead of a domain name",
    "uses_https": "Uses unencrypted HTTP instead of HTTPS",
    "has_at_symbol": "Contains an '@' symbol that can obscure the real destination host",
    "has_double_slash_path": "Contains '//' inside the URL path (possible redirect trick)",
    "has_punycode": "Uses punycode ('xn--') encoding — check carefully for homograph lookalikes",
    "is_shortener": "Uses a URL shortening service that hides the final destination",
    "has_non_standard_port": "Specifies an explicit non-standard network port",
    "suspicious_keyword_count": "Contains phishing-adjacent account or security keywords",
    "has_suspicious_keyword_in_host": "Contains sensitive/brand-related keywords inside the hostname",
    "url_entropy": "High character randomness (entropy) in the URL",
    "hostname_entropy": "High randomness (entropy) in the hostname",
    "has_risky_tld": "Uses a top-level domain frequently observed in abuse reports",
    "has_hex_encoding": "Contains percent-encoded (%XX) characters",
    "has_repeated_chars": "Hostname contains repeated consecutive characters",
    "longest_token_length": "Contains an unusually long alphanumeric token",
    "subdomain_to_host_ratio": "Large portion of the hostname consists of subdomains",
    "has_http_in_path_or_query": "Embeds 'http' inside the path or query string",
    "tld_length": "Unusual top-level domain suffix length",
}


def _build_reasons(
    features: dict[str, float],
    contributions: dict[str, float],
    domain_info: DomainInfoSchema,
    ti_results: list[ThreatIntelResultSchema],
    classification: str,
) -> list[str]:
    reasons: list[str] = []

    # Threat intel matches always surface first
    for ti in ti_results:
        if ti.match_status == "match":
            reasons.append(f"Threat intel match ({ti.provider.replace('_', ' ').title()}): {ti.detail}")
        elif ti.match_status == "unavailable":
            reasons.append(f"External check ({ti.provider.replace('_', ' ').title()}) unavailable — not counted as safe.")
        elif ti.match_status == "error":
            reasons.append(f"External check ({ti.provider.replace('_', ' ').title()}) encountered an error — not counted as safe.")

    # Direct high-signal lexical flags
    if features.get("has_ip_address", 0) == 1:
        reasons.append(_RISK_PHRASES["has_ip_address"] + ".")
    if features.get("has_at_symbol", 0) == 1:
        reasons.append(_RISK_PHRASES["has_at_symbol"] + ".")
    if features.get("has_punycode", 0) == 1:
        reasons.append(_RISK_PHRASES["has_punycode"] + ".")
    if features.get("is_shortener", 0) == 1:
        reasons.append(_RISK_PHRASES["is_shortener"] + ".")
    if features.get("uses_https", 1) == 0:
        reasons.append("URL uses unencrypted HTTP (no HTTPS scheme).")

    # Domain / TLS passive observations
    if domain_info.tls_status == "expired":
        reasons.append("Passive TLS check observed an expired certificate.")
    elif domain_info.tls_status == "invalid":
        reasons.append("Passive TLS check could not verify the certificate trust chain.")
    elif domain_info.dns_status == "blocked":
        reasons.append("Network inspection was blocked because the host resolves to a local/private/reserved IP.")

    # Top ML-attributed risk-increasing features
    ranked_pos = sorted(
        [(k, v) for k, v in contributions.items() if v > 0],
        key=lambda kv: kv[1],
        reverse=True,
    )
    for feat_name, _ in ranked_pos[:5]:
        phrase = _RISK_PHRASES.get(feat_name)
        if not phrase:
            continue
        if feat_name == "uses_https" and features.get("uses_https", 0) == 1:
            continue
        candidate = f"{phrase} (value={features[feat_name]:g})."
        if not any(phrase in r for r in reasons):
            reasons.append(candidate)

    if not reasons:
        if classification == "SAFE":
            reasons.append("No prominent phishing-related lexical indicators were triggered by the ML model.")
        else:
            reasons.append("Combined statistical URL patterns increased the estimated risk score.")

    return reasons[:8]


def _build_recommendations(classification: str, domain_info: DomainInfoSchema, ti_results: list[ThreatIntelResultSchema]) -> list[str]:
    recs: list[str] = []
    if classification == "PHISHING":
        recs.extend(
            [
                "Do NOT enter passwords, payment details, or personal information on this site.",
                "Verify the official domain manually by typing it directly or using a trusted bookmark.",
                "If you received this link via email or SMS, report it to your IT/security team or the impersonated brand.",
                "If you already interacted with this page, change affected passwords immediately and enable MFA.",
            ]
        )
    elif classification == "SUSPICIOUS":
        recs.extend(
            [
                "Proceed with caution — avoid submitting credentials or sensitive data until the domain is verified.",
                "Inspect the registered domain carefully for typos, extra hyphens, or deceptive subdomains.",
                "Confirm the link source independently through an official channel before interacting.",
            ]
        )
    else:
        recs.extend(
            [
                "The URL appears structurally typical, but still verify the sender and page context before signing in.",
                "Keep your browser, operating system, and password manager up to date.",
                "Be cautious of unexpected urgent requests even on familiar-looking domains.",
            ]
        )

    if any(t.match_status in {"unavailable", "error"} for t in ti_results):
        recs.append("One or more external threat intelligence lookups were unavailable; consider cross-checking with a second reputation tool.")
    if domain_info.tls_status in {"invalid", "expired"}:
        recs.append("Do not bypass browser TLS/certificate warnings on this domain.")
    return recs


def _compute_risk_score_and_label(
    ml_probability: float,
    features: dict[str, float],
    domain_info: DomainInfoSchema,
    ti_results: list[ThreatIntelResultSchema],
) -> tuple[int, str, str]:
    """
    Documented hybrid risk scoring formula (0-100):
      - Base score = round(ml_probability * 100)
      - Threat intel verified match -> floor at 92 (strong external signal)
      - Minor bounded adjustments for high-confidence passive signals (TLS invalid/expired, '@' trick, raw IP)
      - Thresholds: 0-34 = SAFE, 35-64 = SUSPICIOUS, 65-100 = PHISHING
    """
    score = ml_probability * 100.0

    # Small honest passive adjustments (never suppress a high ML score)
    if features.get("has_at_symbol", 0) == 1:
        score += 10.0
    if domain_info.tls_status in {"expired", "invalid"}:
        score += 12.0
    if domain_info.dns_status == "blocked":
        score += 8.0

    has_ti_match = any(t.match_status == "match" for t in ti_results)
    if has_ti_match:
        score = max(score, 92.0)

    risk_score = int(round(max(0.0, min(100.0, score))))

    if risk_score >= 65:
        classification = "PHISHING"
    elif risk_score >= 35:
        classification = "SUSPICIOUS"
    else:
        classification = "SAFE"

    return risk_score, classification, CLASSIFICATION_LABELS[classification]


def sync_active_model_version(db: Session, ml_service: MLInferenceService) -> None:
    if not ml_service.is_available:
        return
    version = ml_service.model_version
    existing = db.query(ModelVersion).filter(ModelVersion.version == version).first()
    if existing:
        existing.model_name = ml_service.model_name or "unknown"
        existing.trained_at = str(ml_service.metadata.get("trained_at", ""))
        existing.metrics_json = json.dumps(ml_service.metadata.get("metrics", {}))
        existing.artifact_ref = str(ml_service.metadata.get("model_file", "phishing_model.joblib"))
        existing.is_active = 1
    else:
        db.query(ModelVersion).update({ModelVersion.is_active: 0})
        db.add(
            ModelVersion(
                model_name=ml_service.model_name or "unknown",
                version=version,
                trained_at=str(ml_service.metadata.get("trained_at", "")),
                metrics_json=json.dumps(ml_service.metadata.get("metrics", {})),
                artifact_ref=str(ml_service.metadata.get("model_file", "phishing_model.joblib")),
                is_active=1,
            )
        )
    db.commit()


def run_and_persist_scan(
    db: Session,
    raw_url: str,
    include_network_checks: bool,
    ml_service: MLInferenceService,
    ti_service: ThreatIntelService,
) -> ScanResultSchema:
    normalized = normalize_url(raw_url)
    hostname = (urlsplit(normalized).hostname or "").lower().rstrip(".")
    reg_domain = registered_domain_of(normalized) or hostname

    if not ml_service.is_available:
        raise RuntimeError("ML model is currently unavailable. Train or load a model before scanning.")

    # 1. Shared lexical features
    features = extract_url_features(normalized)

    # 2. ML prediction + per-feature contributions (SHAP or deviation fallback)
    ml_prob, model_confidence, contributions, explain_method = ml_service.predict_with_explanations(features)

    # 3. SSRF-safe passive DNS/TLS check
    domain_info = analyze_domain_passive(normalized, run_network_checks=include_network_checks)

    # 4. Optional threat intelligence lookups (honest unavailable/error states)
    ti_results = ti_service.check_url(normalized)

    # 5. Aggregate honest risk score + classification
    risk_score, classification, classification_label = _compute_risk_score_and_label(
        ml_probability=ml_prob,
        features=features,
        domain_info=domain_info,
        ti_results=ti_results,
    )

    reasons = _build_reasons(features, contributions, domain_info, ti_results, classification)
    recommendations = _build_recommendations(classification, domain_info, ti_results)

    summary = (
        f"Assessed as {classification_label} (risk score {risk_score}/100) using "
        f"{(ml_service.model_name or 'ml_model').replace('_', ' ').title()} lexical analysis"
    )
    if any(t.match_status == "match" for t in ti_results):
        summary += " and an external threat intelligence match."
    else:
        summary += f" ({explain_method.replace('_', ' ')})."

    detection_method = f"ml+{explain_method}"
    if any(t.match_status in {"match", "clean"} for t in ti_results):
        detection_method += "+threat_intel"

    now_utc = datetime.now(timezone.utc)
    scan_row = Scan(
        submitted_url=raw_url.strip(),
        normalized_url=normalized,
        domain=reg_domain,
        classification=classification,
        risk_score=risk_score,
        model_confidence=round(model_confidence, 5),
        ml_probability=round(ml_prob, 5),
        detection_method=detection_method,
        model_version=ml_service.model_version,
        status="completed",
        explanation_summary=summary,
        reasons_json=json.dumps(reasons),
        recommendations_json=json.dumps(recommendations),
        domain_info_json=domain_info.model_dump_json(),
        created_at=now_utc,
    )
    db.add(scan_row)
    db.flush()

    feature_schemas: list[FeatureContributionSchema] = []
    for name, val in features.items():
        contrib = contributions.get(name, 0.0)
        db.add(
            ScanFeature(
                scan_id=scan_row.id,
                feature_name=name,
                feature_value=val,
                contribution=contrib,
            )
        )
        direction = "increases_risk" if contrib > 0.005 else ("decreases_risk" if contrib < -0.005 else "neutral")
        feature_schemas.append(
            FeatureContributionSchema(
                name=name,
                value=val,
                contribution=contrib,
                description=describe_feature(name),
                direction=direction,
            )
        )

    for ti in ti_results:
        db.add(
            ThreatIntelligenceResult(
                scan_id=scan_row.id,
                provider=ti.provider,
                match_status=ti.match_status,
                detail=ti.detail,
                metadata_json=json.dumps(ti.metadata),
                checked_at=ti.checked_at,
            )
        )

    db.commit()
    db.refresh(scan_row)

    # Sort features by absolute contribution for immediate explainability in UI
    feature_schemas.sort(key=lambda f: abs(f.contribution or 0.0), reverse=True)

    return ScanResultSchema(
        id=scan_row.id,
        submitted_url=scan_row.submitted_url,
        normalized_url=scan_row.normalized_url,
        domain=scan_row.domain,
        classification=scan_row.classification,
        classification_label=classification_label,
        risk_score=scan_row.risk_score,
        model_confidence=scan_row.model_confidence,
        ml_probability=scan_row.ml_probability,
        detection_method=scan_row.detection_method,
        model_version=scan_row.model_version,
        status=scan_row.status,
        explanation_summary=scan_row.explanation_summary,
        reasons=reasons,
        recommendations=recommendations,
        features=feature_schemas,
        domain_info=domain_info,
        threat_intel=ti_results,
        disclaimer=DISCLAIMER_TEXT,
        created_at=scan_row.created_at,
    )


def scan_row_to_result(scan_row: Scan) -> ScanResultSchema:
    classification_label = CLASSIFICATION_LABELS.get(scan_row.classification, scan_row.classification)
    reasons = json.loads(scan_row.reasons_json or "[]")
    recommendations = json.loads(scan_row.recommendations_json or "[]")
    raw_domain = json.loads(scan_row.domain_info_json or "{}")
    domain_info = (
        DomainInfoSchema(**raw_domain)
        if raw_domain
        else DomainInfoSchema(
            hostname=scan_row.domain,
            registered_domain=scan_row.domain,
            dns_status="unavailable",
        )
    )

    feature_schemas = [
        FeatureContributionSchema(
            name=f.feature_name,
            value=f.feature_value,
            contribution=f.contribution,
            description=describe_feature(f.feature_name),
            direction=(
                "increases_risk"
                if (f.contribution or 0.0) > 0.005
                else ("decreases_risk" if (f.contribution or 0.0) < -0.005 else "neutral")
            ),
        )
        for f in scan_row.features
    ]
    feature_schemas.sort(key=lambda f: abs(f.contribution or 0.0), reverse=True)

    ti_schemas = [
        ThreatIntelResultSchema(
            provider=t.provider,
            match_status=t.match_status,
            detail=t.detail,
            checked_at=t.checked_at,
            metadata=json.loads(t.metadata_json or "{}"),
        )
        for t in scan_row.threat_intel_results
    ]

    return ScanResultSchema(
        id=scan_row.id,
        submitted_url=scan_row.submitted_url,
        normalized_url=scan_row.normalized_url,
        domain=scan_row.domain,
        classification=scan_row.classification,
        classification_label=classification_label,
        risk_score=scan_row.risk_score,
        model_confidence=scan_row.model_confidence,
        ml_probability=scan_row.ml_probability,
        detection_method=scan_row.detection_method,
        model_version=scan_row.model_version,
        status=scan_row.status,
        explanation_summary=scan_row.explanation_summary,
        reasons=reasons,
        recommendations=recommendations,
        features=feature_schemas,
        domain_info=domain_info,
        threat_intel=ti_schemas,
        disclaimer=DISCLAIMER_TEXT,
        created_at=scan_row.created_at,
    )
