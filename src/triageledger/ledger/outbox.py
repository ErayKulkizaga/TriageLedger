"""PostgreSQL `SKIP LOCKED` Transactional Outbox for dual-write-free event delivery."""

import json
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine


async def enqueue_outbox_event(
    conn: AsyncConnection,
    *,
    aggregate_type: str,
    aggregate_id: str,
    event_type: str,
    idempotency_key: str,
    payload_json: dict[str, Any],
) -> int | None:
    """Insert an outbox event atomically inside an open SQL transaction."""
    row = (
        await conn.execute(
            text(
                "INSERT INTO outbox_events "
                "(aggregate_type, aggregate_id, event_type, idempotency_key, "
                "payload_json, status, attempts, created_at) "
                "VALUES (:aggregate_type, :aggregate_id, :event_type, :idempotency_key, "
                "CAST(:payload_json AS jsonb), 'pending', 0, :created_at) "
                "ON CONFLICT (idempotency_key) DO NOTHING "
                "RETURNING id"
            ),
            {
                "aggregate_type": aggregate_type,
                "aggregate_id": aggregate_id,
                "event_type": event_type,
                "idempotency_key": idempotency_key,
                "payload_json": json.dumps(payload_json),
                "created_at": datetime.now(UTC),
            },
        )
    ).first()
    return int(row[0]) if row is not None else None


async def relay_outbox_batch(
    engine: AsyncEngine,
    *,
    dispatcher: Callable[[dict[str, Any]], Awaitable[None]],
    batch_size: int = 20,
    max_attempts: int = 3,
    aggregate_type: str | None = None,
) -> dict[str, int]:
    """Claim pending events via `FOR UPDATE SKIP LOCKED` and relay with retry/dead-lettering."""
    claimed = 0
    dispatched = 0
    retried = 0
    failed = 0

    async with engine.begin() as conn:
        if aggregate_type:
            claim_sql = text(
                "SELECT id, aggregate_type, aggregate_id, event_type, "
                "idempotency_key, payload_json, attempts "
                "FROM outbox_events "
                "WHERE status = 'pending' AND aggregate_type = :aggregate_type "
                "ORDER BY id ASC LIMIT :batch_size "
                "FOR UPDATE SKIP LOCKED"
            )
            params: dict[str, Any] = {
                "batch_size": batch_size,
                "aggregate_type": aggregate_type,
            }
        else:
            claim_sql = text(
                "SELECT id, aggregate_type, aggregate_id, event_type, "
                "idempotency_key, payload_json, attempts "
                "FROM outbox_events "
                "WHERE status = 'pending' "
                "ORDER BY id ASC LIMIT :batch_size "
                "FOR UPDATE SKIP LOCKED"
            )
            params = {"batch_size": batch_size}

        rows = (await conn.execute(claim_sql, params)).mappings().all()
        claimed = len(rows)

        for row in rows:
            event_id = int(row["id"])
            attempts = int(row["attempts"]) + 1
            event_payload = {
                "id": event_id,
                "aggregate_type": str(row["aggregate_type"]),
                "aggregate_id": str(row["aggregate_id"]),
                "event_type": str(row["event_type"]),
                "idempotency_key": str(row["idempotency_key"]),
                "payload_json": dict(row["payload_json"]),
            }
            try:
                await dispatcher(event_payload)
            except Exception as exc:
                new_status = "failed" if attempts >= max_attempts else "pending"
                await conn.execute(
                    text(
                        "UPDATE outbox_events "
                        "SET status = :status, attempts = :attempts, last_error = :last_error "
                        "WHERE id = :event_id"
                    ),
                    {
                        "status": new_status,
                        "attempts": attempts,
                        "last_error": f"{type(exc).__name__}: {exc}"[:500],
                        "event_id": event_id,
                    },
                )
                if new_status == "failed":
                    failed += 1
                else:
                    retried += 1
            else:
                await conn.execute(
                    text(
                        "UPDATE outbox_events "
                        "SET status = 'dispatched', attempts = :attempts, "
                        "dispatched_at = :dispatched_at, last_error = NULL "
                        "WHERE id = :event_id"
                    ),
                    {
                        "attempts": attempts,
                        "dispatched_at": datetime.now(UTC),
                        "event_id": event_id,
                    },
                )
                dispatched += 1

    return {
        "claimed": claimed,
        "dispatched": dispatched,
        "retried": retried,
        "failed": failed,
    }
