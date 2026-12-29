"""FastAPI application entrypoint for Deception Scan."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import router as api_router
from app.core.config import get_settings
from app.database.base import Base
from app.database.session import SessionLocal, engine
from app.services.ml_service import MLInferenceService
from app.services.scanner_service import sync_active_model_version
from app.services.threat_intel import ThreatIntelService


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Ensure database schema exists (Alembic migrations are also configured for production)
    Base.metadata.create_all(bind=engine)

    ml_service = MLInferenceService()
    ti_service = ThreatIntelService()
    app.state.ml_service = ml_service
    app.state.ti_service = ti_service

    with SessionLocal() as db:
        sync_active_model_version(db, ml_service)

    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=f"{settings.APP_NAME} API",
        description="AI-powered phishing URL detection, explainable risk assessment, and passive domain analysis API.",
        version="1.0.0",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Accept"],
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    @app.exception_handler(Exception)
    async def global_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
        # Never expose stack traces, internal file paths, or secrets
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An unexpected internal error occurred. Please try again later."},
        )

    app.include_router(api_router)
    return app


app = create_app()
