"""Live PostgreSQL + pgvector integration tests verifying dual-role isolation."""

import os

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from triageledger.config import Settings
from triageledger.db import create_ro_engine, create_rw_engine
from triageledger.main import create_app

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.getenv("RUN_DB_INTEGRATION_TESTS") != "1",
        reason="Set RUN_DB_INTEGRATION_TESTS=1 to run live PostgreSQL integration tests.",
    ),
]


async def test_pgvector_extension_enabled() -> None:
    settings = Settings()
    engine = create_rw_engine(settings.database_url)
    try:
        async with engine.connect() as conn:
            result = await conn.execute(
                text("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector')")
            )
            assert result.scalar_one() is True
    finally:
        await engine.dispose()


async def test_agent_ro_can_select_but_cannot_mutate() -> None:
    settings = Settings()
    rw_engine = create_rw_engine(settings.database_url)
    ro_engine = create_ro_engine(settings.agent_ro_database_url)
    inserted_id: int | None = None

    try:
        async with rw_engine.begin() as conn:
            res = await conn.execute(
                text(
                    "INSERT INTO audit_events (event_type, actor, payload_json, created_at) "
                    "VALUES ('phase0_probe', 'pytest', '{}'::jsonb, NOW()) RETURNING id"
                )
            )
            inserted_id = int(res.scalar_one())

        async with ro_engine.connect() as conn:
            res = await conn.execute(
                text("SELECT event_type FROM audit_events WHERE id = :row_id"),
                {"row_id": inserted_id},
            )
            assert res.scalar_one() == "phase0_probe"

        with pytest.raises(DBAPIError):
            async with ro_engine.begin() as conn:
                await conn.execute(
                    text(
                        "INSERT INTO audit_events (event_type, actor, payload_json, created_at) "
                        "VALUES ('illegal_write', 'agent_ro', '{}'::jsonb, NOW())"
                    )
                )

        with pytest.raises(DBAPIError):
            async with ro_engine.begin() as conn:
                await conn.execute(
                    text("UPDATE audit_events SET actor = 'tampered' WHERE id = :row_id"),
                    {"row_id": inserted_id},
                )

        with pytest.raises(DBAPIError):
            async with ro_engine.begin() as conn:
                await conn.execute(
                    text("DELETE FROM audit_events WHERE id = :row_id"),
                    {"row_id": inserted_id},
                )
    finally:
        if inserted_id is not None:
            async with rw_engine.begin() as conn:
                await conn.execute(
                    text("DELETE FROM audit_events WHERE id = :row_id"),
                    {"row_id": inserted_id},
                )
        await rw_engine.dispose()
        await ro_engine.dispose()


async def test_readyz_with_live_postgres() -> None:
    settings = Settings()
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.get("/readyz")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ready",
        "database": "ok",
        "pgvector": True,
    }
