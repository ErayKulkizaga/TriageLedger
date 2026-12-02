"""Live PostgreSQL integration tests for double-entry ledger, concurrency, and triggers."""

import asyncio
import os
import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from triageledger.config import Settings
from triageledger.db import create_ro_engine, create_rw_engine
from triageledger.ledger.schemas import CreateAccountRequest, TransferRequest
from triageledger.ledger.service import (
    create_account,
    get_account,
    post_transfer,
    run_reconciliation,
)
from triageledger.main import create_app

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.getenv("RUN_DB_INTEGRATION_TESTS") != "1",
        reason="Set RUN_DB_INTEGRATION_TESTS=1 to run live PostgreSQL integration tests.",
    ),
]


def _uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


async def test_unbalanced_journal_rejected_by_db_trigger() -> None:
    settings = Settings()
    engine = create_rw_engine(settings.database_url)
    try:
        acc = await create_account(
            engine,
            CreateAccountRequest(
                external_ref=_uid("sys-unbal"), currency="EUR", account_type="system"
            ),
        )
        with pytest.raises(DBAPIError):
            async with engine.begin() as conn:
                je = await conn.execute(
                    text(
                        "INSERT INTO journal_entries "
                        "(idempotency_key, currency, description, memo, created_at) "
                        "VALUES (NULL, 'EUR', 'unbalanced', '', NOW()) RETURNING id"
                    )
                )
                je_id = int(je.scalar_one())
                await conn.execute(
                    text(
                        "INSERT INTO postings "
                        "(journal_entry_id, account_id, amount_minor, created_at) "
                        "VALUES (:je_id, :acc_id, 500, NOW())"
                    ),
                    {"je_id": je_id, "acc_id": acc.id},
                )
    finally:
        await engine.dispose()


async def test_postings_are_immutable_append_only() -> None:
    settings = Settings()
    engine = create_rw_engine(settings.database_url)
    try:
        sys_acc = await create_account(
            engine,
            CreateAccountRequest(
                external_ref=_uid("sys-imm"), currency="EUR", account_type="system"
            ),
        )
        cust_acc = await create_account(
            engine,
            CreateAccountRequest(
                external_ref=_uid("cust-imm"), currency="EUR", account_type="customer"
            ),
        )
        tx = await post_transfer(
            engine,
            TransferRequest(
                source_account_id=sys_acc.id,
                dest_account_id=cust_acc.id,
                currency="EUR",
                amount_minor=10_000,
                description="seed",
            ),
            idempotency_key=_uid("idem-imm"),
        )

        for stmt in (
            "UPDATE postings SET amount_minor = 1 WHERE journal_entry_id = :je_id",
            "DELETE FROM postings WHERE journal_entry_id = :je_id",
            "UPDATE journal_entries SET memo = 'tampered' WHERE id = :je_id",
            "DELETE FROM journal_entries WHERE id = :je_id",
        ):
            with pytest.raises(DBAPIError):
                async with engine.begin() as conn:
                    await conn.execute(text(stmt), {"je_id": tx.journal_entry_id})
    finally:
        await engine.dispose()


async def test_idempotency_replay_and_409_conflict_via_api() -> None:
    settings = Settings()
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            sys_resp = await client.post(
                "/v1/accounts",
                json={
                    "external_ref": _uid("sys-idem"),
                    "currency": "EUR",
                    "account_type": "system",
                },
            )
            cust_resp = await client.post(
                "/v1/accounts",
                json={
                    "external_ref": _uid("cust-idem"),
                    "currency": "EUR",
                    "account_type": "customer",
                },
            )
            assert sys_resp.status_code == 201
            assert cust_resp.status_code == 201
            sys_id = sys_resp.json()["id"]
            cust_id = cust_resp.json()["id"]

            idem_key = _uid("key-replay")
            payload = {
                "source_account_id": sys_id,
                "dest_account_id": cust_id,
                "currency": "EUR",
                "amount_minor": 25_000,
                "description": "initial deposit",
            }
            first = await client.post(
                "/v1/transfers",
                headers={"Idempotency-Key": idem_key},
                json=payload,
            )
            assert first.status_code == 201
            assert first.json()["replayed"] is False

            replay = await client.post(
                "/v1/transfers",
                headers={"Idempotency-Key": idem_key},
                json=payload,
            )
            assert replay.status_code == 201
            assert replay.json()["replayed"] is True
            assert replay.json()["journal_entry_id"] == first.json()["journal_entry_id"]

            tampered = dict(payload)
            tampered["amount_minor"] = 99_999
            conflict = await client.post(
                "/v1/transfers",
                headers={"Idempotency-Key": idem_key},
                json=tampered,
            )
            assert conflict.status_code == 409


async def test_business_rules_insufficient_currency_and_frozen() -> None:
    settings = Settings()
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            eur_a = (
                await client.post(
                    "/v1/accounts",
                    json={
                        "external_ref": _uid("eur-a"),
                        "currency": "EUR",
                        "account_type": "customer",
                    },
                )
            ).json()["id"]
            eur_b = (
                await client.post(
                    "/v1/accounts",
                    json={
                        "external_ref": _uid("eur-b"),
                        "currency": "EUR",
                        "account_type": "customer",
                    },
                )
            ).json()["id"]
            usd_c = (
                await client.post(
                    "/v1/accounts",
                    json={
                        "external_ref": _uid("usd-c"),
                        "currency": "USD",
                        "account_type": "customer",
                    },
                )
            ).json()["id"]

            insufficient = await client.post(
                "/v1/transfers",
                headers={"Idempotency-Key": _uid("k-insuff")},
                json={
                    "source_account_id": eur_a,
                    "dest_account_id": eur_b,
                    "currency": "EUR",
                    "amount_minor": 100,
                },
            )
            assert insufficient.status_code == 422

            mismatch = await client.post(
                "/v1/transfers",
                headers={"Idempotency-Key": _uid("k-curr")},
                json={
                    "source_account_id": eur_a,
                    "dest_account_id": usd_c,
                    "currency": "EUR",
                    "amount_minor": 100,
                },
            )
            assert mismatch.status_code == 422

            async with app.state.rw_engine.begin() as conn:
                await conn.execute(
                    text("UPDATE accounts SET status = 'frozen' WHERE id = :id"),
                    {"id": eur_b},
                )
            frozen = await client.post(
                "/v1/transfers",
                headers={"Idempotency-Key": _uid("k-frozen")},
                json={
                    "source_account_id": eur_a,
                    "dest_account_id": eur_b,
                    "currency": "EUR",
                    "amount_minor": 100,
                },
            )
            assert frozen.status_code == 423


async def test_concurrent_bidirectional_transfers_zero_deadlocks() -> None:
    settings = Settings()
    engine = create_rw_engine(settings.database_url)
    try:
        treasury = await create_account(
            engine,
            CreateAccountRequest(
                external_ref=_uid("sys-conc"), currency="EUR", account_type="system"
            ),
        )
        acc_a = await create_account(
            engine,
            CreateAccountRequest(
                external_ref=_uid("cust-a"), currency="EUR", account_type="customer"
            ),
        )
        acc_b = await create_account(
            engine,
            CreateAccountRequest(
                external_ref=_uid("cust-b"), currency="EUR", account_type="customer"
            ),
        )

        await post_transfer(
            engine,
            TransferRequest(
                source_account_id=treasury.id,
                dest_account_id=acc_a.id,
                currency="EUR",
                amount_minor=100_000,
                description="fund A",
            ),
            idempotency_key=_uid("seed-a"),
        )
        await post_transfer(
            engine,
            TransferRequest(
                source_account_id=treasury.id,
                dest_account_id=acc_b.id,
                currency="EUR",
                amount_minor=100_000,
                description="fund B",
            ),
            idempotency_key=_uid("seed-b"),
        )

        tasks = []
        for idx in range(20):
            tasks.append(
                post_transfer(
                    engine,
                    TransferRequest(
                        source_account_id=acc_a.id,
                        dest_account_id=acc_b.id,
                        currency="EUR",
                        amount_minor=1_000,
                        description=f"a->b {idx}",
                    ),
                    idempotency_key=_uid(f"ab-{idx}"),
                )
            )
            tasks.append(
                post_transfer(
                    engine,
                    TransferRequest(
                        source_account_id=acc_b.id,
                        dest_account_id=acc_a.id,
                        currency="EUR",
                        amount_minor=500,
                        description=f"b->a {idx}",
                    ),
                    idempotency_key=_uid(f"ba-{idx}"),
                )
            )

        results = await asyncio.gather(*tasks)
        assert len(results) == 40

        final_a = await get_account(engine, acc_a.id)
        final_b = await get_account(engine, acc_b.id)
        assert final_a.balance_minor == 100_000 - (20 * 1_000) + (20 * 500)
        assert final_b.balance_minor == 100_000 + (20 * 1_000) - (20 * 500)
        assert final_a.balance_minor + final_b.balance_minor == 200_000

        recon = await run_reconciliation(engine)
        assert recon.is_balanced is True
        assert recon.global_net_minor == 0
        assert recon.mismatched_accounts == 0
    finally:
        await engine.dispose()


async def test_reconciliation_detects_intentional_drift() -> None:
    settings = Settings()
    engine = create_rw_engine(settings.database_url)
    cust_id: int | None = None
    original_bal = 5_000
    try:
        sys_acc = await create_account(
            engine,
            CreateAccountRequest(
                external_ref=_uid("sys-rec"), currency="EUR", account_type="system"
            ),
        )
        cust = await create_account(
            engine,
            CreateAccountRequest(
                external_ref=_uid("cust-rec"), currency="EUR", account_type="customer"
            ),
        )
        cust_id = cust.id
        await post_transfer(
            engine,
            TransferRequest(
                source_account_id=sys_acc.id,
                dest_account_id=cust.id,
                currency="EUR",
                amount_minor=original_bal,
            ),
            idempotency_key=_uid("rec-seed"),
        )

        async with engine.begin() as conn:
            await conn.execute(
                text("UPDATE accounts SET balance_minor = :corrupted WHERE id = :id"),
                {"corrupted": original_bal + 777, "id": cust_id},
            )

        recon = await run_reconciliation(engine)
        assert recon.is_balanced is False
        assert recon.mismatched_accounts >= 1
        matching = [m for m in recon.mismatches if m.account_id == cust_id]
        assert len(matching) == 1
        assert matching[0].drift_minor == 777
    finally:
        if cust_id is not None:
            async with engine.begin() as conn:
                await conn.execute(
                    text("UPDATE accounts SET balance_minor = :bal WHERE id = :id"),
                    {"bal": original_bal, "id": cust_id},
                )
        await engine.dispose()


async def test_agent_ro_can_read_ledger_but_cannot_write() -> None:
    settings = Settings()
    ro_engine = create_ro_engine(settings.agent_ro_database_url)
    try:
        async with ro_engine.connect() as conn:
            acc_res = await conn.execute(text("SELECT COUNT(*) FROM accounts"))
            post_res = await conn.execute(text("SELECT COUNT(*) FROM postings"))
            assert int(acc_res.scalar_one()) >= 0
            assert int(post_res.scalar_one()) >= 0

        with pytest.raises(DBAPIError):
            async with ro_engine.begin() as conn:
                await conn.execute(
                    text(
                        "INSERT INTO postings "
                        "(journal_entry_id, account_id, amount_minor, created_at) "
                        "VALUES (1, 1, 100, NOW())"
                    )
                )
    finally:
        await ro_engine.dispose()
