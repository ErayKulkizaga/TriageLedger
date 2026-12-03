"""Live PostgreSQL tests for SHA-256 hash-chained audit, SKIP LOCKED outbox & sharding."""

import asyncio
import os
import uuid
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text

from benchmarks.bench_hot_account import _run_batch
from triageledger.config import Settings
from triageledger.db import create_ro_engine, create_rw_engine
from triageledger.ledger.audit_chain import append_chained_audit_event, verify_audit_chain_pg
from triageledger.ledger.outbox import enqueue_outbox_event, relay_outbox_batch
from triageledger.main import create_app

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.getenv("RUN_DB_INTEGRATION_TESTS") != "1",
        reason="Set RUN_DB_INTEGRATION_TESTS=1 to run live PostgreSQL integration tests.",
    ),
]


async def test_postgres_audit_hash_chain_concurrent_append_and_sql_tamper_detection() -> None:
    """Concurrent advisory-locked audit appends link cleanly and SQL tampering fails check."""
    settings = Settings()
    rw_engine = create_rw_engine(settings.database_url)
    ro_engine = create_ro_engine(settings.agent_ro_database_url)
    stream = f"stream-{uuid.uuid4().hex[:10]}"

    try:
        appended = await asyncio.gather(
            *[
                append_chained_audit_event(
                    rw_engine,
                    stream_name=stream,
                    event_type="HOLD_TRIAGED",
                    actor="analyst_mlro",
                    payload_json={"alert_index": idx, "decision": "ESCALATE_SAR_AND_VOID"},
                )
                for idx in range(8)
            ]
        )
        assert sorted(int(r["seq_no"]) for r in appended) == list(range(1, 9))

        app = create_app(settings)
        app.state.rw_engine = rw_engine
        app.state.ro_engine = ro_engine
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            verify_resp = await client.get("/v1/audit/verify", params={"stream_name": stream})
            assert verify_resp.status_code == 200
            report = verify_resp.json()
            assert report["valid"] is True
            assert report["checked_count"] == 8
            assert report["tampered_ids"] == []
            assert len(report["merkle_root"]) == 64

        # Simulate raw DBA SQL tampering on seq_no=4, verify detection, then restore cleanly.
        target_id = next(int(r["id"]) for r in appended if int(r["seq_no"]) == 4)
        async with rw_engine.begin() as conn:
            await conn.execute(
                text("UPDATE audit_hash_chain SET actor = 'malicious_dba' WHERE id = :row_id"),
                {"row_id": target_id},
            )
        try:
            tampered_report = await verify_audit_chain_pg(ro_engine, stream_name=stream)
            assert tampered_report["valid"] is False
            assert tampered_report["tampered_ids"] == [target_id]
        finally:
            async with rw_engine.begin() as conn:
                await conn.execute(
                    text("UPDATE audit_hash_chain SET actor = 'analyst_mlro' WHERE id = :row_id"),
                    {"row_id": target_id},
                )

        restored_report = await verify_audit_chain_pg(ro_engine, stream_name=stream)
        assert restored_report["valid"] is True
    finally:
        await rw_engine.dispose()
        await ro_engine.dispose()


async def test_postgres_skip_locked_outbox_concurrent_workers_and_retry_chaos() -> None:
    """SKIP LOCKED workers process events once concurrently and dead-letter poison payloads."""
    settings = Settings()
    rw_engine = create_rw_engine(settings.database_url)
    agg_type = f"hold-{uuid.uuid4().hex[:8]}"
    poison_type = f"poison-{uuid.uuid4().hex[:8]}"

    try:
        async with rw_engine.begin() as conn:
            for idx in range(6):
                await enqueue_outbox_event(
                    conn,
                    aggregate_type=agg_type,
                    aggregate_id=str(1000 + idx),
                    event_type="HOLD_VOIDED",
                    idempotency_key=f"{agg_type}-{idx}",
                    payload_json={"hold_id": 1000 + idx, "amount_minor": 9500},
                )
            await enqueue_outbox_event(
                conn,
                aggregate_type=poison_type,
                aggregate_id="9999",
                event_type="WEBHOOK_FAIL",
                idempotency_key=f"{poison_type}-0",
                payload_json={"hold_id": 9999},
            )

        delivered_ids: list[int] = []

        async def _ok_dispatch(event: dict[str, Any]) -> None:
            delivered_ids.append(int(event["id"]))
            await asyncio.sleep(0.01)

        worker_one, worker_two = await asyncio.gather(
            relay_outbox_batch(
                rw_engine, dispatcher=_ok_dispatch, batch_size=3, aggregate_type=agg_type
            ),
            relay_outbox_batch(
                rw_engine, dispatcher=_ok_dispatch, batch_size=3, aggregate_type=agg_type
            ),
        )
        assert worker_one["dispatched"] + worker_two["dispatched"] == 6
        assert len(set(delivered_ids)) == 6

        async def _failing_dispatch(_event: dict[str, Any]) -> None:
            raise ConnectionError("Downstream SAR webhook timeout")

        r1 = await relay_outbox_batch(
            rw_engine, dispatcher=_failing_dispatch, max_attempts=3, aggregate_type=poison_type
        )
        r2 = await relay_outbox_batch(
            rw_engine, dispatcher=_failing_dispatch, max_attempts=3, aggregate_type=poison_type
        )
        r3 = await relay_outbox_batch(
            rw_engine, dispatcher=_failing_dispatch, max_attempts=3, aggregate_type=poison_type
        )
        assert r1["retried"] == 1
        assert r2["retried"] == 1
        assert r3["failed"] == 1
    finally:
        await rw_engine.dispose()


async def test_postgres_hot_account_sharding_contention_smoke() -> None:
    """Run empirical 1-fee vs 8-shard contention batch against live PostgreSQL."""
    report = await _run_batch(num_transfers=32)
    single_stats: Any = report["single_fee_account"]
    sharded_stats: Any = report["sharded_fee_accounts_8x"]
    assert float(single_stats["tps"]) > 0.0
    assert float(sharded_stats["tps"]) > 0.0
    assert int(sharded_stats["swept_minor"]) == 32 * 100
