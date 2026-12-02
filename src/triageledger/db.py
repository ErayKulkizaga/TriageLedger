"""Database base metadata, core audit model, and dual-role engine factories."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import DateTime, MetaData, String, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Shared SQLAlchemy declarative base with deterministic constraint names."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class AuditEvent(Base):
    """Append-only audit trail for ledger, scoring, and agent triage actions."""

    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


def create_rw_engine(database_url: str) -> AsyncEngine:
    """Create the read-write async engine for ledger and risk services."""
    return create_async_engine(database_url, pool_pre_ping=True)


def create_ro_engine(database_url: str) -> AsyncEngine:
    """Create the strictly read-only async engine for agent and MCP tools."""
    return create_async_engine(database_url, pool_pre_ping=True)


async def check_db_readiness(engine: AsyncEngine) -> tuple[bool, bool]:
    """Verify PostgreSQL connectivity and whether the `vector` extension is enabled."""
    async with engine.connect() as conn:
        await conn.execute(text("SELECT 1"))
        result = await conn.execute(
            text("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector')")
        )
        pgvector_enabled = bool(result.scalar_one())
    return True, pgvector_enabled
