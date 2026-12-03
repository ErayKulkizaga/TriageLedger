"""Durable PostgreSQL LangGraph checkpointer for crash-resilient HITL triage."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver


def normalize_psycopg_conninfo(database_url: str) -> str:
    """Convert SQLAlchemy Postgres URLs (`postgresql+asyncpg://`) into libpq conninfo."""
    if database_url.startswith("postgresql+asyncpg://"):
        return database_url.replace("postgresql+asyncpg://", "postgresql://", 1)
    if database_url.startswith("postgresql+psycopg://"):
        return database_url.replace("postgresql+psycopg://", "postgresql://", 1)
    return database_url


@asynccontextmanager
async def open_postgres_checkpointer(database_url: str) -> AsyncIterator[AsyncPostgresSaver]:
    """Open an initialized `AsyncPostgresSaver` backed by PostgreSQL."""
    conninfo = normalize_psycopg_conninfo(database_url)
    async with AsyncPostgresSaver.from_conn_string(conninfo) as saver:
        await saver.setup()
        yield saver
