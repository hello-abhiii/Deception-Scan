"""Pydantic request/response schemas for Deception Scan API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048, description="URL to assess for phishing indicators.")
    include_network_checks: bool = Field(
        default=True,
        description="Whether to run SSRF-protected passive DNS/TLS checks (never fetches webpage HTML).",
    )

    @field_validator("url")
    @classmethod
    def strip_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("URL cannot be blank.")
        return cleaned


class FeatureContributionSchema(BaseModel):
    name: str
    value: float
    contribution: float | None = None
    description: str = ""
    direction: str = "neutral"  # increases_risk | decreases_risk | neutral


class ThreatIntelResultSchema(BaseModel):
    provider: str
    match_status: str  # match | clean | unavailable | error
    detail: str
    checked_at: datetime
    metadata: dict[str, Any] = Field(default_factory=dict)


class DomainInfoSchema(BaseModel):
    hostname: str
    registered_domain: str
    dns_status: str  # resolved | blocked | unavailable
    resolved_ips: list[str] = Field(default_factory=list)
    dns_records: dict[str, list[str]] = Field(default_factory=dict)
    tls_status: str = "unavailable"  # valid | expired | invalid | unavailable | skipped
    tls_issuer: str | None = None
    tls_not_after: str | None = None
    tls_days_remaining: int | None = None
    notes: list[str] = Field(default_factory=list)


class ScanResultSchema(BaseModel):
    id: int
    submitted_url: str
    normalized_url: str
    domain: str
    classification: str  # SAFE | SUSPICIOUS | PHISHING
    classification_label: str  # Likely Legitimate | Suspicious | Potential Phishing
    risk_score: int = Field(..., ge=0, le=100)
    model_confidence: float = Field(..., ge=0.0, le=1.0)
    ml_probability: float = Field(..., ge=0.0, le=1.0)
    detection_method: str
    model_version: str
    status: str
    explanation_summary: str
    reasons: list[str]
    recommendations: list[str]
    features: list[FeatureContributionSchema]
    domain_info: DomainInfoSchema
    threat_intel: list[ThreatIntelResultSchema]
    disclaimer: str
    created_at: datetime


class ScanListItemSchema(BaseModel):
    id: int
    submitted_url: str
    normalized_url: str
    domain: str
    classification: str
    classification_label: str
    risk_score: int
    model_confidence: float
    model_version: str
    status: str
    created_at: datetime


class PaginatedScansSchema(BaseModel):
    items: list[ScanListItemSchema]
    total: int
    page: int
    page_size: int
    total_pages: int


class DailyActivityPoint(BaseModel):
    date: str
    total: int
    safe: int
    suspicious: int
    phishing: int


class TopIndicatorItem(BaseModel):
    feature_name: str
    count: int
    description: str


class DashboardStatsSchema(BaseModel):
    total_scans: int
    safe_count: int
    suspicious_count: int
    phishing_count: int
    phishing_rate_percent: float
    suspicious_rate_percent: float
    safe_rate_percent: float
    recent_scans: list[ScanListItemSchema]
    daily_activity: list[DailyActivityPoint]
    top_indicators: list[TopIndicatorItem]
    model_available: bool
    model_name: str | None
    model_version: str | None
    data_note: str


class HealthResponseSchema(BaseModel):
    status: str
    app_name: str
    environment: str
    model_available: bool
    model_name: str | None
    model_version: str | None
    database_connected: bool
    configured_threat_intel_providers: list[str]


class ModelInfoSchema(BaseModel):
    available: bool
    model_name: str | None = None
    model_display_name: str | None = None
    model_version: str | None = None
    trained_at: str | None = None
    feature_count: int | None = None
    shap_available: bool = False
    xgboost_available: bool = False
    metrics: dict[str, Any] = Field(default_factory=dict)
    dataset: dict[str, Any] = Field(default_factory=dict)
    selection_criterion: str | None = None
    classification_thresholds: dict[str, int] = Field(default_factory=dict)


class DeleteResponseSchema(BaseModel):
    deleted: bool
    count: int
    message: str
