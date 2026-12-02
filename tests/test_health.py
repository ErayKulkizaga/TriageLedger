"""Unit tests for Settings and FastAPI health/readiness endpoints."""

from httpx import ASGITransport, AsyncClient

from triageledger.config import Settings
from triageledger.main import create_app


async def test_healthz_returns_ok() -> None:
    app = create_app(Settings(llm_provider="cassette"))
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/healthz")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "triageledger"
    assert body["llm_provider"] == "cassette"
    assert "version" in body


def test_settings_defaults_and_sync_url() -> None:
    settings = Settings(
        database_url="postgresql+asyncpg://user:pass@db.example.com:5432/triageledger",
    )
    assert settings.llm_provider == "cassette"
    assert (
        settings.sync_database_url
        == "postgresql+psycopg://user:pass@db.example.com:5432/triageledger"
    )
