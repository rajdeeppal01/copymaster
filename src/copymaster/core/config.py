"""Application configuration powered by pydantic-settings."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables and `.env`."""

    model_config = SettingsConfigDict(
        env_prefix="COPYMASTER_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["development", "production", "test"] = "development"
    log_level: str = "INFO"

    # Database
    database_url: str = f"sqlite+aiosqlite:///{(PROJECT_ROOT / 'data' / 'copymaster.db').as_posix()}"

    # Storage
    storage_backend: Literal["local", "s3"] = "local"
    storage_local_dir: Path = PROJECT_ROOT / "data" / "artifacts"
    storage_s3_endpoint: str | None = None
    storage_s3_bucket: str = "copymaster"
    storage_s3_access_key: str | None = None
    storage_s3_secret_key: str | None = None

    # Config rule directories
    rules_dir: Path = PROJECT_ROOT / "config" / "rules"

    # Redis / ARQ
    redis_url: str = "redis://localhost:6379/0"

    # Discovery & DNS
    dns_nameservers: list[str] = Field(default_factory=lambda: ["1.1.1.1", "8.8.8.8"])
    dns_concurrency: int = 40
    dns_timeout_seconds: float = 3.0
    ct_stream_url: str = "wss://certstream.calidog.io/"

    # Thresholds & Safety
    pre_score_inspect_threshold: int = 30
    pre_score_vlm_threshold: int = 45
    alert_min_score: int = 65
    inspect_timeout_ms: int = 15000
    allow_private_inspect_urls: bool = False

    # Pluggable VLM Provider
    vlm_provider: Literal["gemini", "openai", "ollama", "mock"] = "gemini"
    gemini_api_key: str | None = None
    gemini_model: str = "gemini-2.5-flash"
    openai_api_key: str | None = None
    openai_model: str = "gpt-4o-mini"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5vl:7b"

    # Alerting Webhooks
    slack_webhook_url: str | None = None
    generic_webhook_url: str | None = None

    # Authentication & Security (enable in production)
    auth_enabled: bool = False
    api_key: str = "dev-copymaster-api-key-change-me"
    admin_username: str = "admin"
    admin_password: str = "change-me-admin"
    secret_key: str = "dev-session-secret-change-me-in-prod"
    session_ttl_seconds: int = 86400

    # Scheduled Scans
    scan_cron_hour_utc: int = 2
    scan_max_candidates_scheduled: int = 250
    baseline_max_age_days: int = 7

    @field_validator("dns_nameservers", mode="before")
    @classmethod
    def _parse_nameservers(cls, value: object) -> list[str]:
        if isinstance(value, str):
            return [ns.strip() for ns in value.split(",") if ns.strip()]
        if isinstance(value, list):
            return [str(ns).strip() for ns in value if str(ns).strip()]
        return ["1.1.1.1", "8.8.8.8"]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime settings."""
    settings = Settings()
    settings.storage_local_dir.mkdir(parents=True, exist_ok=True)
    if settings.database_url.startswith("sqlite"):
        raw_path = settings.database_url.split("///", maxsplit=1)[-1]
        if raw_path and raw_path != ":memory:":
            Path(raw_path).parent.mkdir(parents=True, exist_ok=True)
    return settings
