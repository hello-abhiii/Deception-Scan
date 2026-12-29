"""
End-to-end Multi-Pillar URL & Website Scanning Orchestrator for Deception Scan.

Combines all three verification pillars:
  1. URL Forensics: normalization (root slash stripped), typosquatting/homoglyph/
     TLD-mismatch & official-brand check, 32 shared lexical features + XGBoost/SHAP.
  2. Safe Passive Content & Behavioral Analysis: SSRF-protected static HTML
     inspection (no JS execution) checking urgency phrasing, sensitive data forms,
     external form actions, suspicious payment methods, dead/broken links, and
     page-title vs domain brand mismatch.
  3. Technical Footprint & External Verification: ICANN RDAP domain age lookup,
     certifi-verified TLS certificate inspection, DNS records, and modular threat
     intelligence (Google Safe Browsing, PhishTank, VirusTotal).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.scan import ModelVersion, Scan, ScanFeature, ThreatIntelligenceResult
from app.schemas.scan import (
    BrandCheckSchema,
    ContentAnalysisSchema,
    DomainInfoSchema,
    FeatureContributionSchema,
    PillarScoresSchema,
    ScanResultSchema,
    ThreatIntelResultSchema,
    VerificationLinksSchema,
    WhoisInfoSchema,
)
from app.services.content_analyzer import analyze_page_content_safe
from app.services.domain_analyzer import analyze_domain_passive
from app.services.ml_service import MLInferenceService, describe_feature
from app.services.threat_intel import ThreatIntelService
from app.services.typosquat import analyze_brand_and_typosquat
from app.services.whois_service import lookup_domain_age_rdap
from ml.features.url_features import extract_url_features, normalize_url, registered_domain_of

CLASSIFICATION_LABELS = {
    "SAFE": "Likely Legitimate",
    "SUSPICIOUS": "Suspicious",
    "PHISHING": "Potential Phishing",
}

DISCLAIMER_TEXT = (
    "Automated multi-pillar risk assessment only — not a security guarantee. HTTPS alone never proves "
    "a site is legitimate. Automated URL, content, and RDAP checks can produce both false positives "
    "and false negatives; always verify sensitive links independently."
)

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


def _build_verification_links(normalized_url: str, reg_domain: str) -> VerificationLinksSchema:
    enc_url = quote(normalized_url, safe="")
    enc_domain = quote(reg_domain, safe="")
    return VerificationLinksSchema(
        icann_lookup=f"https://lookup.icann.org/en/lookup?name={enc_domain}",
        google_safe_browsing_report=f"https://transparencyreport.google.com/safe-browsing/search?url={enc_url}",
        virustotal_search=f"https://www.virustotal.com/gui/domain/{enc_domain}",
        search_engine_verify=f"https://www.google.com/search?q={quote(reg_domain + ' official website', safe='')}",
    )


def _compute_content_score(content: ContentAnalysisSchema, is_official_brand: bool) -> int:
    if content.status != "analyzed":
        return 0
    score = 0
    if content.title_brand_mismatch:
        score += 32
    if content.external_form_actions:
        score += 28
    if content.urgency_phrases:
        score += min(25, 10 + 5 * len(content.urgency_phrases))
    if content.has_otp_or_card_field and not is_official_brand:
        score += 22
    if content.suspicious_payment_phrases and not is_official_brand:
        score += 18
    if content.trust_dead_links >= 2 or (content.total_links >= 8 and content.dead_link_ratio >= 0.45):
        score += 15
    if content.has_meta_refresh:
        score += 10
    return min(75, score)


def _compute_multi_pillar_risk(
    ml_probability: float,
    features: dict[str, float],
    brand_check: BrandCheckSchema,
    content: ContentAnalysisSchema,
    whois_info: WhoisInfoSchema,
    domain_info: DomainInfoSchema,
    ti_results: list[ThreatIntelResultSchema],
) -> tuple[int, str, str, PillarScoresSchema]:
    """
    Transparent multi-pillar risk score (0-100):
      1. URL ML score (0-100), dampened only when PhiUSIIL path-length bias would
         falsely spike an official or established (>1yr) domain with clean content.
      2. Typosquatting / Brand Impersonation adjustment (0 to +58).
      3. Content & Behavioral red-flag score (0 to +75).
      4. RDAP Domain Age adjustment (<30d: +35, 30-180d: +15, >=365d & clean: -18).
      5. TLS / DNS adjustment (expired/invalid TLS: +12, blocked IP: +8, '@' trick: +10).
      6. Threat Intel match floor (>=92 if any configured provider flags the URL).
    """
    raw_ml_score = ml_probability * 100.0
    content_score = _compute_content_score(content, brand_check.is_official_brand_domain)
    has_ti_match = any(t.match_status == "match" for t in ti_results)
    age_days = whois_info.domain_age_days

    # Domain age adjustment
    domain_age_adj = 0
    if age_days is not None:
        if age_days < 30:
            domain_age_adj = 35
        elif age_days < 180:
            domain_age_adj = 15
        elif age_days >= 365 and content_score < 20 and brand_check.risk_adjustment == 0 and not has_ti_match:
            domain_age_adj = -18

    # Guard against PhiUSIIL's 0%-legitimate-path artifact on genuine deep links
    effective_ml_score = raw_ml_score
    if (
        brand_check.is_official_brand_domain
        and not has_ti_match
        and content_score < 20
        and domain_info.tls_status != "invalid"
    ):
        effective_ml_score = min(effective_ml_score, 12.0)
    elif (
        age_days is not None
        and age_days >= 365
        and features.get("path_length", 0) > 0
        and features.get("has_at_symbol", 0) == 0
        and features.get("has_ip_address", 0) == 0
        and features.get("has_punycode", 0) == 0
        and brand_check.risk_adjustment == 0
        and content_score < 20
        and not has_ti_match
    ):
        effective_ml_score = min(effective_ml_score, 40.0)

    tls_dns_adj = 0
    if features.get("has_at_symbol", 0) == 1:
        tls_dns_adj += 10
    if domain_info.tls_status in {"expired", "invalid"}:
        tls_dns_adj += 12
    if domain_info.dns_status == "blocked":
        tls_dns_adj += 8

    total = effective_ml_score + brand_check.risk_adjustment + content_score + domain_age_adj + tls_dns_adj
    ti_floor: int | None = None
    if has_ti_match:
        ti_floor = 92
        total = max(total, 92.0)

    risk_score = int(round(max(0.0, min(100.0, total))))
    if risk_score >= 65:
        classification = "PHISHING"
    elif risk_score >= 35:
        classification = "SUSPICIOUS"
    else:
        classification = "SAFE"

    pillars = PillarScoresSchema(
        url_ml_score=int(round(effective_ml_score)),
        typosquat_adjustment=int(brand_check.risk_adjustment),
        content_score=int(content_score),
        domain_age_adjustment=int(domain_age_adj),
        tls_dns_adjustment=int(tls_dns_adj),
        threat_intel_floor=ti_floor,
    )
    return risk_score, classification, CLASSIFICATION_LABELS[classification], pillars


def _build_reasons(
    features: dict[str, float],
    contributions: dict[str, float],
    brand_check: BrandCheckSchema,
    content: ContentAnalysisSchema,
    whois_info: WhoisInfoSchema,
    domain_info: DomainInfoSchema,
    ti_results: list[ThreatIntelResultSchema],
    classification: str,
) -> list[str]:
    reasons: list[str] = []

    # 1. Threat intel matches
    for ti in ti_results:
        if ti.match_status == "match":
            reasons.append(f"Threat intel match ({ti.provider.replace('_', ' ').title()}): {ti.detail}")

    # 2. Brand / Typosquatting findings
    reasons.extend(brand_check.findings)

    # 3. Domain age (RDAP) findings
    if whois_info.status == "available" and whois_info.notes:
        reasons.append(f"Domain age (ICANN RDAP): {whois_info.notes[0]}")

    # 4. Content & behavioral red flags
    reasons.extend(content.findings)

    # 5. Direct lexical high-signal flags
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
    else:
        reasons.append("HTTPS is enabled (note: encryption alone does not prove a site is legitimate).")

    # 6. Domain / TLS status
    if domain_info.tls_status == "valid":
        issuer_txt = f" ({domain_info.tls_issuer})" if domain_info.tls_issuer else ""
        reasons.append(f"TLS certificate verified against trusted CA bundle{issuer_txt}.")
    elif domain_info.tls_status == "expired":
        reasons.append("Passive TLS check observed an expired certificate.")
    elif domain_info.tls_status == "invalid":
        reasons.append("Passive TLS check could not verify the certificate trust chain.")
    elif domain_info.dns_status == "blocked":
        reasons.append("Network inspection was blocked because the host resolves to a local/private/reserved IP.")

    # 7. Unavailable external feeds surfaced honestly
    unavail = [ti.provider.replace("_", " ").title() for ti in ti_results if ti.match_status == "unavailable"]
    if unavail:
        reasons.append(f"External threat intel unavailable ({', '.join(unavail)}) — not counted as safe.")

    # 8. Top ML lexical feature contributors (skip spurious brand/special-char noise on official domains)
    if not brand_check.is_official_brand_domain:
        ranked_pos = sorted([(k, v) for k, v in contributions.items() if v > 0.05], key=lambda kv: kv[1], reverse=True)
        for feat_name, _ in ranked_pos[:3]:
            phrase = _RISK_PHRASES.get(feat_name)
            if not phrase or (feat_name == "uses_https" and features.get("uses_https", 0) == 1):
                continue
            candidate = f"ML lexical signal: {phrase} (value={features[feat_name]:g})."
            if not any(phrase in r for r in reasons):
                reasons.append(candidate)

    if not reasons:
        reasons.append(
            "No prominent phishing indicators were detected across URL, content, and domain-age checks."
            if classification == "SAFE"
            else "Combined risk signals elevated the overall score."
        )
    return reasons[:12]


def _build_recommendations(
    classification: str,
    domain_info: DomainInfoSchema,
    brand_check: BrandCheckSchema,
    whois_info: WhoisInfoSchema,
    ti_results: list[ThreatIntelResultSchema],
) -> list[str]:
    recs: list[str] = []
    if classification == "PHISHING":
        recs.extend(
            [
                "Do NOT enter passwords, OTPs, ATM PINs, payment details, or personal information on this site.",
                "Open a new tab and search for the official brand name to verify the genuine domain.",
                "Cross-check this URL using ICANN Lookup, Google Safe Browsing Transparency Report, or VirusTotal below.",
                "If you already submitted credentials, change passwords immediately and enable MFA.",
            ]
        )
    elif classification == "SUSPICIOUS":
        recs.extend(
            [
                "Proceed with caution — avoid submitting credentials, OTPs, or payment details until verified.",
                "Check the actual registered domain right before the first single slash (/) for subtle misspellings.",
                "Confirm domain age via ICANN Lookup and compare against official search results.",
            ]
        )
    else:
        recs.extend(
            [
                "No strong phishing indicators stood out, but remember: HTTPS and a padlock icon do not guarantee trustworthiness.",
                "Always double-check the sender and URL before entering passwords, OTPs, or card details.",
                "Keep your browser and password manager up to date (password managers won't autofill on lookalike domains).",
            ]
        )

    if brand_check.impersonated_brand:
        recs.append(f"This domain resembles '{brand_check.impersonated_brand.title()}' — visit the official site via a trusted bookmark instead.")
    if whois_info.domain_age_days is not None and whois_info.domain_age_days < 30:
        recs.append("Extremely young domain (< 30 days old): be very cautious of any login, banking, or shopping requests.")
    if any(t.match_status in {"unavailable", "error"} for t in ti_results):
        recs.append("One or more automated reputation APIs are not configured; use the manual verification links below for a second opinion.")
    if domain_info.tls_status in {"invalid", "expired"}:
        recs.append("Do not bypass browser TLS/certificate warnings on this domain.")
    return recs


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
    settings = get_settings()
    normalized = normalize_url(raw_url)
    hostname = (urlsplit(normalized).hostname or "").lower().rstrip(".")
    reg_domain = registered_domain_of(normalized) or hostname

    if not ml_service.is_available:
        raise RuntimeError("ML model is currently unavailable. Train or load a model before scanning.")

    # Pillar 1: URL Forensics (shared 32 features + ML/SHAP + typosquat/brand check)
    features = extract_url_features(normalized)
    ml_prob, model_confidence, contributions, explain_method = ml_service.predict_with_explanations(features)
    brand_raw = analyze_brand_and_typosquat(normalized)
    brand_check = BrandCheckSchema(
        is_official_brand_domain=brand_raw.is_official_brand_domain,
        matched_official_brand=brand_raw.matched_official_brand,
        impersonated_brand=brand_raw.impersonated_brand,
        attack_type=brand_raw.attack_type,
        risk_adjustment=brand_raw.risk_adjustment,
        findings=brand_raw.findings,
    )

    # Pillar 3a: SSRF-safe passive DNS & certifi-verified TLS
    domain_info = analyze_domain_passive(normalized, run_network_checks=include_network_checks)

    # Pillar 3b: Free ICANN RDAP domain age lookup
    if include_network_checks and settings.ENABLE_RDAP_LOOKUP and domain_info.dns_status != "blocked":
        whois_info = lookup_domain_age_rdap(reg_domain, timeout=settings.NETWORK_TIMEOUT_SECONDS)
    else:
        whois_info = WhoisInfoSchema(
            domain=reg_domain,
            status="unavailable",
            notes=["RDAP domain age lookup skipped or blocked."],
        )

    # Pillar 2: Safe passive HTML content & behavioral analysis
    if include_network_checks and settings.ENABLE_CONTENT_ANALYSIS and domain_info.dns_status != "blocked":
        content_analysis = analyze_page_content_safe(
            normalized,
            is_official_brand=brand_check.is_official_brand_domain,
            timeout=settings.NETWORK_TIMEOUT_SECONDS + 1.0,
        )
    else:
        content_analysis = ContentAnalysisSchema(
            status="blocked" if domain_info.dns_status == "blocked" else "unavailable",
            notes=[
                "Content scan blocked: host points to a local/private/reserved address."
                if domain_info.dns_status == "blocked"
                else "Passive content scan skipped."
            ],
        )

    # Pillar 3c: Optional Threat Intel APIs (Google Safe Browsing, PhishTank, VirusTotal)
    ti_results = ti_service.check_url(normalized)
    verification_links = _build_verification_links(normalized, reg_domain)

    # Multi-pillar risk aggregation
    risk_score, classification, classification_label, pillar_scores = _compute_multi_pillar_risk(
        ml_probability=ml_prob,
        features=features,
        brand_check=brand_check,
        content=content_analysis,
        whois_info=whois_info,
        domain_info=domain_info,
        ti_results=ti_results,
    )

    reasons = _build_reasons(
        features, contributions, brand_check, content_analysis, whois_info, domain_info, ti_results, classification
    )
    recommendations = _build_recommendations(classification, domain_info, brand_check, whois_info, ti_results)

    summary = (
        f"Assessed as {classification_label} (risk score {risk_score}/100) using multi-pillar analysis: "
        f"URL/brand forensics, {(ml_service.model_name or 'ml_model').replace('_', ' ').title()} + {explain_method.replace('_', ' ')}"
    )
    if content_analysis.status == "analyzed":
        summary += ", passive HTML content inspection"
    if whois_info.status == "available":
        summary += ", and ICANN RDAP domain age"
    summary += "."

    detection_method = f"multi_pillar+ml+{explain_method}"
    if content_analysis.status == "analyzed":
        detection_method += "+content"
    if whois_info.status == "available":
        detection_method += "+rdap"
    if any(t.match_status in {"match", "clean"} for t in ti_results):
        detection_method += "+threat_intel"

    # Store full enriched payload inside domain_info_json (zero breaking schema changes)
    envelope = domain_info.model_dump()
    envelope["_v2"] = {
        "whois_info": whois_info.model_dump(),
        "brand_check": brand_check.model_dump(),
        "content_analysis": content_analysis.model_dump(),
        "verification_links": verification_links.model_dump(),
        "pillar_scores": pillar_scores.model_dump(),
    }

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
        domain_info_json=json.dumps(envelope),
        created_at=now_utc,
    )
    db.add(scan_row)
    db.flush()

    feature_schemas: list[FeatureContributionSchema] = []
    for name, val in features.items():
        contrib = contributions.get(name, 0.0)
        db.add(ScanFeature(scan_id=scan_row.id, feature_name=name, feature_value=val, contribution=contrib))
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
        whois_info=whois_info,
        brand_check=brand_check,
        content_analysis=content_analysis,
        verification_links=verification_links,
        pillar_scores=pillar_scores,
        threat_intel=ti_results,
        disclaimer=DISCLAIMER_TEXT,
        created_at=scan_row.created_at,
    )


def scan_row_to_result(scan_row: Scan) -> ScanResultSchema:
    classification_label = CLASSIFICATION_LABELS.get(scan_row.classification, scan_row.classification)
    reasons = json.loads(scan_row.reasons_json or "[]")
    recommendations = json.loads(scan_row.recommendations_json or "[]")
    raw_domain = json.loads(scan_row.domain_info_json or "{}")
    v2 = raw_domain.pop("_v2", None) if isinstance(raw_domain, dict) else None

    domain_info = (
        DomainInfoSchema(**raw_domain)
        if raw_domain
        else DomainInfoSchema(hostname=scan_row.domain, registered_domain=scan_row.domain, dns_status="unavailable")
    )

    whois_info = WhoisInfoSchema(**v2["whois_info"]) if v2 and v2.get("whois_info") else None
    brand_check = BrandCheckSchema(**v2["brand_check"]) if v2 and v2.get("brand_check") else None
    content_analysis = ContentAnalysisSchema(**v2["content_analysis"]) if v2 and v2.get("content_analysis") else None
    verification_links = (
        VerificationLinksSchema(**v2["verification_links"])
        if v2 and v2.get("verification_links")
        else _build_verification_links(scan_row.normalized_url, scan_row.domain)
    )
    pillar_scores = PillarScoresSchema(**v2["pillar_scores"]) if v2 and v2.get("pillar_scores") else None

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
        whois_info=whois_info,
        brand_check=brand_check,
        content_analysis=content_analysis,
        verification_links=verification_links,
        pillar_scores=pillar_scores,
        threat_intel=ti_schemas,
        disclaimer=DISCLAIMER_TEXT,
        created_at=scan_row.created_at,
    )
