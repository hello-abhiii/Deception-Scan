"""REST API route handlers for Deception Scan."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import FileResponse
from sqlalchemy import desc, func, text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import SlidingWindowRateLimiter, make_rate_limit_dependency
from app.database.session import get_db
from app.models.scan import Scan, ScanFeature
from app.schemas.scan import (
    DailyActivityPoint,
    DashboardStatsSchema,
    DeleteResponseSchema,
    HealthResponseSchema,
    ModelInfoSchema,
    PaginatedScansSchema,
    ScanListItemSchema,
    ScanRequest,
    ScanResultSchema,
    TopIndicatorItem,
)
from app.services.ml_service import MLInferenceService, describe_feature
from app.services.scanner_service import (
    CLASSIFICATION_LABELS,
    run_and_persist_scan,
    scan_row_to_result,
)
from app.services.threat_intel import ThreatIntelService

router = APIRouter(prefix="/api", tags=["Deception Scan API"])

_rate_limiter = SlidingWindowRateLimiter(max_requests=get_settings().RATE_LIMIT_PER_MINUTE, window_seconds=60)
rate_limit_dep = make_rate_limit_dependency(_rate_limiter)

ALLOWED_PLOTS: frozenset[str] = frozenset(
    {"model_comparison.png", "confusion_matrix.png", "roc_pr_curves.png", "feature_importance.png"}
)


def _get_ml(request: Request) -> MLInferenceService:
    return request.app.state.ml_service


def _get_ti(request: Request) -> ThreatIntelService:
    return request.app.state.ti_service


def _to_list_item(row: Scan) -> ScanListItemSchema:
    return ScanListItemSchema(
        id=row.id,
        submitted_url=row.submitted_url,
        normalized_url=row.normalized_url,
        domain=row.domain,
        classification=row.classification,
        classification_label=CLASSIFICATION_LABELS.get(row.classification, row.classification),
        risk_score=row.risk_score,
        model_confidence=row.model_confidence,
        model_version=row.model_version,
        status=row.status,
        created_at=row.created_at,
    )


@router.get("/health", response_model=HealthResponseSchema)
def health_check(request: Request, db: Session = Depends(get_db)) -> HealthResponseSchema:
    settings = get_settings()
    ml = _get_ml(request)
    ti = _get_ti(request)
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_ok = False

    return HealthResponseSchema(
        status="ok" if db_ok else "degraded",
        app_name=settings.APP_NAME,
        environment=settings.APP_ENV,
        model_available=ml.is_available,
        model_name=ml.model_name,
        model_version=ml.model_version if ml.is_available else None,
        database_connected=db_ok,
        configured_threat_intel_providers=ti.configured_provider_names(),
    )


@router.post("/scan", response_model=ScanResultSchema, status_code=status.HTTP_201_CREATED, dependencies=[Depends(rate_limit_dep)])
def scan_url(
    payload: ScanRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> ScanResultSchema:
    ml = _get_ml(request)
    ti = _get_ti(request)

    if not ml.is_available:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="ML model is not loaded. Please train the model before scanning.",
        )

    try:
        return run_and_persist_scan(
            db=db,
            raw_url=payload.url,
            include_network_checks=payload.include_network_checks,
            ml_service=ml,
            ti_service=ti,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc


@router.get("/scans", response_model=PaginatedScansSchema)
def list_scans(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    classification: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=200),
    db: Session = Depends(get_db),
) -> PaginatedScansSchema:
    query = db.query(Scan)
    if classification and classification.upper() in {"SAFE", "SUSPICIOUS", "PHISHING"}:
        query = query.filter(Scan.classification == classification.upper())
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        query = query.filter(Scan.normalized_url.ilike(pattern) | Scan.domain.ilike(pattern))

    total = int(query.count())
    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
    rows = (
        query.order_by(desc(Scan.created_at), desc(Scan.id))
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return PaginatedScansSchema(
        items=[_to_list_item(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get("/scans/{scan_id}", response_model=ScanResultSchema)
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> ScanResultSchema:
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    return scan_row_to_result(row)


@router.delete("/scans/{scan_id}", response_model=DeleteResponseSchema)
def delete_scan(scan_id: int, db: Session = Depends(get_db)) -> DeleteResponseSchema:
    row = db.query(Scan).filter(Scan.id == scan_id).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    db.delete(row)
    db.commit()
    return DeleteResponseSchema(deleted=True, count=1, message=f"Deleted scan #{scan_id}.")


@router.delete("/scans", response_model=DeleteResponseSchema)
def clear_scan_history(db: Session = Depends(get_db)) -> DeleteResponseSchema:
    count = int(db.query(Scan).count())
    db.query(ScanFeature).delete()
    db.query(Scan).delete()
    db.commit()
    return DeleteResponseSchema(deleted=True, count=count, message=f"Cleared {count} scan record(s).")


@router.get("/dashboard/stats", response_model=DashboardStatsSchema)
def dashboard_stats(request: Request, db: Session = Depends(get_db)) -> DashboardStatsSchema:
    ml = _get_ml(request)
    total = int(db.query(func.count(Scan.id)).scalar() or 0)

    counts_raw = db.query(Scan.classification, func.count(Scan.id)).group_by(Scan.classification).all()
    counts = {cls: int(c) for cls, c in counts_raw}
    safe_c = counts.get("SAFE", 0)
    susp_c = counts.get("SUSPICIOUS", 0)
    phish_c = counts.get("PHISHING", 0)

    denom = max(total, 1)
    recent_rows = db.query(Scan).order_by(desc(Scan.created_at), desc(Scan.id)).limit(8).all()

    # Daily scan activity grouped by YYYY-MM-DD
    daily_map: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "safe": 0, "suspicious": 0, "phishing": 0})
    all_dates = db.query(Scan.created_at, Scan.classification).order_by(Scan.created_at.asc()).all()
    for dt, cls in all_dates:
        day = dt.strftime("%Y-%m-%d")
        daily_map[day]["total"] += 1
        if cls == "SAFE":
            daily_map[day]["safe"] += 1
        elif cls == "SUSPICIOUS":
            daily_map[day]["suspicious"] += 1
        elif cls == "PHISHING":
            daily_map[day]["phishing"] += 1

    daily_activity = [
        DailyActivityPoint(date=day, **vals) for day, vals in sorted(daily_map.items())[-30:]
    ]

    # Most common risk-increasing indicators across stored scans
    top_counter: Counter[str] = Counter()
    risk_feats = (
        db.query(ScanFeature.feature_name)
        .filter(ScanFeature.contribution.isnot(None), ScanFeature.contribution > 0.02)
        .all()
    )
    for (fname,) in risk_feats:
        top_counter[fname] += 1

    top_indicators = [
        TopIndicatorItem(feature_name=name, count=cnt, description=describe_feature(name))
        for name, cnt in top_counter.most_common(8)
    ]

    return DashboardStatsSchema(
        total_scans=total,
        safe_count=safe_c,
        suspicious_count=susp_c,
        phishing_count=phish_c,
        phishing_rate_percent=round(100.0 * phish_c / denom, 1) if total else 0.0,
        suspicious_rate_percent=round(100.0 * susp_c / denom, 1) if total else 0.0,
        safe_rate_percent=round(100.0 * safe_c / denom, 1) if total else 0.0,
        recent_scans=[_to_list_item(r) for r in recent_rows],
        daily_activity=daily_activity,
        top_indicators=top_indicators,
        model_available=ml.is_available,
        model_name=ml.model_name,
        model_version=ml.model_version if ml.is_available else None,
        data_note=(
            "Live application scan statistics from the database. These counts reflect submitted scans, "
            "NOT historical ML accuracy (see /api/model/performance for held-out test metrics)."
        ),
    )


@router.get("/model/info", response_model=ModelInfoSchema)
def model_info(request: Request) -> ModelInfoSchema:
    ml = _get_ml(request)
    if not ml.is_available:
        return ModelInfoSchema(available=False)
    meta = ml.metadata
    return ModelInfoSchema(
        available=True,
        model_name=meta.get("model_name"),
        model_display_name=meta.get("model_display_name"),
        model_version=meta.get("model_version"),
        trained_at=meta.get("trained_at"),
        feature_count=meta.get("feature_count"),
        shap_available=bool(meta.get("shap_available", False)),
        xgboost_available=bool(meta.get("xgboost_available", False)),
        metrics=meta.get("metrics", {}),
        dataset=meta.get("dataset", {}),
        selection_criterion=meta.get("selection_criterion"),
        classification_thresholds=meta.get("classification_thresholds", {}),
    )


@router.get("/model/performance")
def model_performance(request: Request) -> dict[str, Any]:
    ml = _get_ml(request)
    if not ml.evaluation_report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Model evaluation report is not available.",
        )
    report = dict(ml.evaluation_report)
    report["available_plots"] = [
        name
        for name in sorted(ALLOWED_PLOTS)
        if (get_settings().model_dir_path.parent / "evaluation" / name).exists()
    ]
    return report


@router.get("/model/plots/{plot_name}")
def get_evaluation_plot(plot_name: str) -> FileResponse:
    if plot_name not in ALLOWED_PLOTS:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Plot not found.")
    plot_path: Path = get_settings().model_dir_path.parent / "evaluation" / plot_name
    if not plot_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Plot file not found.")
    return FileResponse(plot_path, media_type="image/png")
