from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "HaloTrace"
    env: str = "development"
    database_url: str = "sqlite:///./halotrace.db"
    max_upload_bytes: int = Field(default=1_048_576, ge=1, le=10_485_760)
    max_text_bytes: int = Field(default=262_144, ge=1, le=2_097_152)
    ingest_rate_limit: int = Field(default=20, ge=1, le=1_000)
    detection_window_seconds: int = Field(default=300, ge=30, le=86_400)
    failure_threshold: int = Field(default=5, ge=2, le=1_000)
    spray_user_threshold: int = Field(default=5, ge=2, le=1_000)
    alert_cooldown_seconds: int = Field(default=900, ge=0, le=86_400)
    allowed_upload_extensions: set[str] = {".log", ".txt"}

    model_config = SettingsConfigDict(
        env_prefix="HALOTRACE_",
        env_file=".env",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
