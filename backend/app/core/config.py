"""Environment-driven application configuration."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_ROOT = Path(__file__).resolve().parent.parent.parent
PROJECT_ROOT = BACKEND_ROOT.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "Deception Scan"
    APP_ENV: str = "development"
    APP_DEBUG: bool = False
    API_HOST: str = "0.0.0.0"
    API_PORT: int = 8000

    CORS_ORIGINS: str = "http://localhost:3000,http://127.0.0.1:3000"

    DATABASE_URL: str = f"sqlite:///{(BACKEND_ROOT / 'deceptionscan.db').as_posix()}"

    RATE_LIMIT_PER_MINUTE: int = 30

    MODEL_DIR: str = "ml/saved_models"
    ACTIVE_MODEL_FILE: str = "phishing_model.joblib"
    MODEL_METADATA_FILE: str = "model_metadata.json"

    ENABLE_PASSIVE_DNS_LOOKUP: bool = True
    ENABLE_TLS_INSPECTION: bool = True
    NETWORK_TIMEOUT_SECONDS: float = 4.0

    GOOGLE_SAFE_BROWSING_API_KEY: str = ""
    PHISHTANK_API_KEY: str = ""
    VIRUSTOTAL_API_KEY: str = ""
    ENABLE_CONTENT_ANALYSIS: bool = True
    ENABLE_RDAP_LOOKUP: bool = True
    THREAT_INTEL_TIMEOUT_SECONDS: float = 5.0
    THREAT_INTEL_CACHE_TTL_SECONDS: int = 900

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def model_dir_path(self) -> Path:
        p = Path(self.MODEL_DIR)
        return p if p.is_absolute() else (BACKEND_ROOT / p)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
