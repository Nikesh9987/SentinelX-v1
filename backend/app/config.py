"""
SentinelX — Next-Gen AI SIEM
Author : Nikesh Mandal
LinkedIn: https://www.linkedin.com/in/nikesh-mandal-6a208a216/
GitHub  : https://github.com/Nikesh9987
License : MIT (c) Nikesh Mandal

Central configuration. Reads backend/.env via pydantic-settings.
All API keys are optional; missing keys automatically fall back to mock mode.
"""

from functools import lru_cache
from pathlib import Path
from typing import Dict, List

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url

# ---------------------------------------------------------------------------
# Paths & branding
# ---------------------------------------------------------------------------
BASE_DIR: Path = Path(__file__).resolve().parent.parent  # ...\backend
PROJECT_ROOT: Path = BASE_DIR.parent

APP_VERSION = "1.0.0"
APP_TITLE = "SentinelX — Next-Gen AI SIEM"
APP_DESCRIPTION = (
    "AI-powered SIEM & SOAR-Lite platform: log normalization, Sigma-lite YAML detections "
    "mapped to MITRE ATT&CK, AI alert triage and threat-intel enrichment.\n\n"
    "**Author:** Nikesh Mandal  \n"
    "**LinkedIn:** https://www.linkedin.com/in/nikesh-mandal-6a208a216/  \n"
    "**GitHub:** https://github.com/Nikesh9987"
)
AUTHOR_NAME = "Nikesh Mandal"
AUTHOR_LINKEDIN = "https://www.linkedin.com/in/nikesh-mandal-6a208a216/"
AUTHOR_GITHUB = "https://github.com/Nikesh9987"
REPO_URL = "https://github.com/Nikesh9987/SentinelX-v1"

DEFAULT_INGEST_KEY = "change-me-to-a-long-random-string"
VALID_AI_PROVIDERS = {"gemini", "groq", "openai", "mock"}


class Settings(BaseSettings):
    """Application settings (env vars are case-insensitive)."""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ---- App ----
    app_name: str = "SentinelX"
    app_env: str = "development"
    app_host: str = "127.0.0.1"
    app_port: int = 8000

    # ---- Database ----
    database_url: str = "sqlite:///./data/sentinelx.db"

    # ---- CORS (comma-separated string) ----
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    # ---- Ingestion security ----
    ingest_api_key: str = DEFAULT_INGEST_KEY

    # ---- AI triage ----
    ai_provider: str = "mock"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-1.5-flash"
    groq_api_key: str = ""
    groq_model: str = "llama-3.1-8b-instant"
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"

    # ---- Threat intel ----
    abuseipdb_api_key: str = ""
    virustotal_api_key: str = ""

    # ---- Detection engine ----
    rules_dir: str = "./rules"
    auto_triage: bool = True
    auto_enrich: bool = True

    # ------------------------------------------------------------------ validators
    @field_validator("ai_provider", mode="before")
    @classmethod
    def _normalize_provider(cls, v: object) -> str:
        value = str(v or "mock").strip().lower()
        return value if value in VALID_AI_PROVIDERS else "mock"

    @field_validator(
        "gemini_api_key",
        "groq_api_key",
        "openai_api_key",
        "abuseipdb_api_key",
        "virustotal_api_key",
        "ingest_api_key",
        mode="before",
    )
    @classmethod
    def _strip_keys(cls, v: object) -> str:
        return str(v or "").strip()

    # ------------------------------------------------------------------ derived
    @property
    def is_production(self) -> bool:
        return self.app_env.strip().lower() in {"prod", "production"}

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip().rstrip("/") for o in self.cors_origins.split(",") if o.strip()]

    @property
    def resolved_database_url(self) -> str:
        """Normalize the DB URL: absolute SQLite path, psycopg2 driver for Postgres."""
        url = self.database_url.strip()

        if url.startswith("postgres://"):
            url = "postgresql+psycopg2://" + url[len("postgres://"):]
        elif url.startswith("postgresql://"):
            url = "postgresql+psycopg2://" + url[len("postgresql://"):]

        prefix = "sqlite:///"
        if url.startswith(prefix) and ":memory:" not in url:
            raw_path = url[len(prefix):]
            path = Path(raw_path)
            if not path.is_absolute():
                path = (BASE_DIR / path).resolve()
            path.parent.mkdir(parents=True, exist_ok=True)
            url = prefix + path.as_posix()
        return url

    @property
    def is_sqlite(self) -> bool:
        return self.resolved_database_url.startswith("sqlite")

    @property
    def safe_database_url(self) -> str:
        """Database URL with the password masked (safe for logs / banner)."""
        try:
            return make_url(self.resolved_database_url).render_as_string(hide_password=True)
        except Exception:
            return "<invalid DATABASE_URL>"

    @property
    def rules_path(self) -> Path:
        path = Path(self.rules_dir)
        if not path.is_absolute():
            path = BASE_DIR / path
        return path.resolve()

    @property
    def ingest_key_is_default(self) -> bool:
        return self.ingest_api_key in ("", DEFAULT_INGEST_KEY)

    # ---- AI / TI availability ----
    @property
    def effective_ai_provider(self) -> str:
        """Selected provider, or 'mock' if its API key is missing."""
        keys = {
            "gemini": self.gemini_api_key,
            "groq": self.groq_api_key,
            "openai": self.openai_api_key,
        }
        if self.ai_provider in keys and keys[self.ai_provider]:
            return self.ai_provider
        return "mock"

    @property
    def abuseipdb_enabled(self) -> bool:
        return bool(self.abuseipdb_api_key)

    @property
    def virustotal_enabled(self) -> bool:
        return bool(self.virustotal_api_key)

    def integrations_status(self) -> Dict[str, object]:
        """Non-secret integration status for /api/health and the CLI banner."""
        return {
            "ai_provider_requested": self.ai_provider,
            "ai_provider_active": self.effective_ai_provider,
            "abuseipdb": "live" if self.abuseipdb_enabled else "mock",
            "virustotal": "live" if self.virustotal_enabled else "mock",
            "auto_triage": self.auto_triage,
            "auto_enrich": self.auto_enrich,
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


settings: Settings = get_settings()