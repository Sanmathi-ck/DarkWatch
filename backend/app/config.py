import os
from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "DarkWatch"
    APP_ENV: str = "development"
    SECRET_KEY: str = "darkwatch-default-secret-change-in-production"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440
    DATABASE_URL: str = "sqlite:///./darkwatch.db"
    CORS_ORIGINS: str = "*"
    HIBP_API_KEY: str = ""
    NVD_API_KEY: str = ""
    DEV_EMAIL_MODE: bool = True
    FROM_EMAIL: str = "noreply@darkwatch.local"
    SCAN_TIMEOUT_SECONDS: float = 10.0
    RATE_LIMIT_PER_MINUTE: int = 60

    model_config = SettingsConfigDict(extra="ignore")

    @property
    def cors_origins_list(self) -> list[str]:
        if self.CORS_ORIGINS.strip() == "*":
            return ["*"]
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
