"""Application settings supporting cloud-first and on-prem deployments."""

from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed runtime configuration loaded from environment variables and `.env`."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = "development"
    log_level: str = "INFO"

    database_url: str = (
        "postgresql+asyncpg://ledger_app:dev_only_change_me@localhost:5432/triageledger"
    )
    agent_ro_database_url: str = (
        "postgresql+asyncpg://agent_ro:agent_ro_dev_only@localhost:5432/triageledger"
    )

    llm_provider: Literal["cassette", "gemini", "groq", "openrouter", "ollama"] = "cassette"
    llm_base_url: str = ""
    llm_model: str = "qwen3:4b"
    llm_api_key: str = ""

    embedding_provider: str = "fastembed"
    embedding_model: str = "BAAI/bge-small-en-v1.5"
    reranker_model: str = "Xenova/ms-marco-MiniLM-L-6-v2"

    agent_max_tool_calls: int = 6
    agent_max_steps: int = 10

    otel_service_name: str = "triageledger-api"
    otel_exporter_otlp_endpoint: str = ""

    kafka_bootstrap_servers: str = ""
    kafka_topic_prefix: str = "triageledger.events"
    kafka_client_id: str = "triageledger-outbox-relay"

    public_demo_mode: bool = False
    trust_proxy_headers: bool = False
    api_auth_token: str = ""
    rate_limit_read_per_min: int = 120
    rate_limit_write_per_min: int = 30
    max_request_body_bytes: int = 65_536
    cors_allow_origins: str = ""

    @property
    def cors_origins_list(self) -> list[str]:
        """Parse comma-separated CORS origin allowlist (never returns wildcard `*`)."""
        return [
            origin.strip()
            for origin in self.cors_allow_origins.split(",")
            if origin.strip() and origin.strip() != "*"
        ]

    @property
    def sync_database_url(self) -> str:
        """Return a synchronous SQLAlchemy/Alembic connection string."""
        if self.database_url.startswith("postgresql+asyncpg://"):
            return self.database_url.replace("postgresql+asyncpg://", "postgresql+psycopg://", 1)
        if self.database_url.startswith("postgresql://"):
            return self.database_url.replace("postgresql://", "postgresql+psycopg://", 1)
        return self.database_url


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
