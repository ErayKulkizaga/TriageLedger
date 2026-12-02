"""Live PostgreSQL integration tests for Phase 1.5 holds, sharding, and 3-way settlement."""

import asyncio
import os
import uuid

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text

from triageledger.config import Settings
from triageledger.db import create_rw_engine
from triageledger.ledger.holds import capture_hold, create_hold, void_hold
from triageledger.ledger.schemas import CreateAccountRequest, CreateHoldRequest, TransferRequest
from triageledger.ledger.service import (
    HoldAlreadyResolvedError,
    create_account,
    get_account,
    post_transfer,
    run_reconciliation,
)
from triageledger.ledger.sharding import create_fee_shards, pick_fee_shard, sweep_fee_shards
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


async def test_hold_reserves_available_balance_and_captures_cleanly() -> None:
    settings = Settings()
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            sys_id = (
                await client.post(
                    "/v1/accounts",
                    json={
                        "external_ref": _uid("sys-h"),
                        "currency": "EUR",
                        "account_type": "system",
                    },
                )
            ).json()["id"]
            acc_a = (
                await client.post(
                    "/v1/accounts",
                    json={
                        "external_ref": _uid("cust-ha"),
                        "currency": "EUR",
                        "account_type": "customer",
                    },
                )
            ).json()["id"]
            acc_b = (
                await client.post(
                    "/v1/accounts",
                    json={
                        "external_ref": _uid("cust-hb"),
                        "currency": "EUR",
                        "account_type": "customer",
                    },
                )
            ).json()["id"]

            await client.post(
                "/v1/transfers",
                headers={"Idempotency-Key": _uid("seed-ha")},
                json={
                    "source_account_id": sys_id,
                    "dest_account_id": acc_a,
                    "currency": "EUR",
                    "amount_minor": 10_000,
                },
            )

            hold_resp = await client.post(
                "/v1/holds",
                headers={"Idempotency-Key": _uid("hold-k")},
                json={
                    "source_account_id": acc_a,
                    "dest_account_id": acc_b,
                    "currency": "EUR",
                    "amount_minor": 7_000,
                    "reason": "risk_score_high",
                },
            )
            assert hold_resp.status_code == 201
            hold_id = hold_resp.json()["hold_id"]

            acc_a_state = (await client.get(f"/v1/accounts/{acc_a}")).json()
            assert acc_a_state["balance_minor"] == 10_000
            assert acc_a_state["held_minor"] == 7_000
            assert acc_a_state["available_balance_minor"] == 3_000

            over_spend = await client.post(
                "/v1/transfers",
                headers={"Idempotency-Key": _uid("overspend")},
                json={
                    "source_account_id": acc_a,
                    "dest_account_id": acc_b,
                    "currency": "EUR",
                    "amount_minor": 4_000,
                },
            )
            assert over_spend.status_code == 422

            captured = await client.post(
                f"/v1/holds/{hold_id}/capture",
                json={"actor": "analyst_1", "reason": "verified_legitimate"},
            )
            assert captured.status_code == 200
            assert captured.json()["status"] == "captured"
            assert captured.json()["captured_journal_entry_id"] is not None

            final_a = (await client.get(f"/v1/accounts/{acc_a}")).json()
            final_b = (await client.get(f"/v1/accounts/{acc_b}")).json()
            assert final_a["balance_minor"] == 3_000
            assert final_a["held_minor"] == 0
            assert final_b["balance_minor"] == 7_000

            recon = await run_reconciliation(app.state.rw_engine)
            assert recon.is_balanced is True


async def test_hold_void_restores_available_balance() -> None:
    settings = Settings()
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            sys_id = (
                await client.post(
                    "/v1/accounts",
                    json={
                        "external_ref": _uid("sys-v"),
                        "currency": "EUR",
                        "account_type": "system",
                    },
                )
            ).json()["id"]
            acc_a = (
                await client.post(
                    "/v1/accounts",
                    json={
                        "external_ref": _uid("cust-va"),
                        "currency": "EUR",
                        "account_type": "customer",
                    },
                )
            ).json()["id"]
            acc_b = (
                await client.post(
                    "/v1/accounts",
                    json={
                        "external_ref": _uid("cust-vb"),
                        "currency": "EUR",
                        "account_type": "customer",
                    },
                )
            ).json()["id"]

            await client.post(
                "/v1/transfers",
                headers={"Idempotency-Key": _uid("seed-va")},
                json={
                    "source_account_id": sys_id,
                    "dest_account_id": acc_a,
                    "currency": "EUR",
                    "amount_minor": 8_000,
                },
            )

            hold_id = (
                await client.post(
                    "/v1/holds",
                    headers={"Idempotency-Key": _uid("hold-v")},
                    json={
                        "source_account_id": acc_a,
                        "dest_account_id": acc_b,
                        "currency": "EUR",
                        "amount_minor": 6_000,
                    },
                )
            ).json()["hold_id"]

            voided = await client.post(
                f"/v1/holds/{hold_id}/void",
                json={"actor": "analyst_2", "reason": "sar_escalated_blocked"},
            )
            assert voided.status_code == 200
            assert voided.json()["status"] == "voided"

            acc_a_after = (await client.get(f"/v1/accounts/{acc_a}")).json()
            assert acc_a_after["held_minor"] == 0
            assert acc_a_after["available_balance_minor"] == 8_000

            tx = await client.post(
                "/v1/transfers",
                headers={"Idempotency-Key": _uid("post-void-tx")},
                json={
                    "source_account_id": acc_a,
                    "dest_account_id": acc_b,
                    "currency": "EUR",
                    "amount_minor": 6_000,
                },
            )
            assert tx.status_code == 201


async def test_concurrent_capture_and_void_race_exactly_one_wins() -> None:
    settings = Settings()
    engine = create_rw_engine(settings.database_url)
    try:
        treasury = await create_account(
            engine,
            CreateAccountRequest(
                external_ref=_uid("sys-race"), currency="EUR", account_type="system"
            ),
        )
        acc_a = await create_account(
            engine,
            CreateAccountRequest(
                external_ref=_uid("race-a"), currency="EUR", account_type="customer"
            ),
        )
        acc_b = await create_account(
            engine,
            CreateAccountRequest(
                external_ref=_uid("race-b"), currency="EUR", account_type="customer"
            ),
        )
        await post_transfer(
            engine,
            TransferRequest(
                source_account_id=treasury.id,
                dest_account_id=acc_a.id,
                currency="EUR",
                amount_minor=10_000,
            ),
            idempotency_key=_uid("race-seed"),
        )
        hold = await create_hold(
            engine,
            CreateHoldRequest(
                source_account_id=acc_a.id,
                dest_account_id=acc_b.id,
                currency="EUR",
                amount_minor=5_000,
            ),
            idempotency_key=_uid("race-hold"),
        )

        coros = []
        for idx in range(5):
            coros.append(capture_hold(engine, hold.hold_id, actor=f"cap-{idx}"))
            coros.append(void_hold(engine, hold.hold_id, actor=f"void-{idx}"))

        outcomes = await asyncio.gather(*coros, return_exceptions=True)
        successes = [o for o in outcomes if not isinstance(o, BaseException)]
        conflicts = [o for o in outcomes if isinstance(o, HoldAlreadyResolvedError)]

        assert len(successes) == 1
        assert len(conflicts) == 9

        final_a = await get_account(engine, acc_a.id)
        final_b = await get_account(engine, acc_b.id)
        assert final_a.held_minor == 0
        assert final_a.balance_minor + final_b.balance_minor == 10_000

        recon = await run_reconciliation(engine)
        assert recon.is_balanced is True
    finally:
        await engine.dispose()


async def test_hot_account_sharding_and_sweep_conservation() -> None:
    settings = Settings()
    engine = create_rw_engine(settings.database_url)
    prefix = _uid("shards")
    try:
        treasury = await create_account(
            engine,
            CreateAccountRequest(
                external_ref=f"{prefix}-sys", currency="EUR", account_type="system"
            ),
        )
        payer = await create_account(
            engine,
            CreateAccountRequest(
                external_ref=f"{prefix}-payer", currency="EUR", account_type="customer"
            ),
        )
        await post_transfer(
            engine,
            TransferRequest(
                source_account_id=treasury.id,
                dest_account_id=payer.id,
                currency="EUR",
                amount_minor=50_000,
            ),
            idempotency_key=f"{prefix}-fund",
        )

        master_id, shard_ids = await create_fee_shards(engine, prefix, "EUR", num_shards=8)

        tasks = []
        for idx in range(40):
            key = f"{prefix}-fee-{idx}"
            shard_id = pick_fee_shard(shard_ids, key)
            tasks.append(
                post_transfer(
                    engine,
                    TransferRequest(
                        source_account_id=payer.id,
                        dest_account_id=shard_id,
                        currency="EUR",
                        amount_minor=100,
                        description="platform fee",
                    ),
                    idempotency_key=key,
                )
            )
        await asyncio.gather(*tasks)

        swept_total = await sweep_fee_shards(
            engine,
            shard_ids,
            master_id,
            "EUR",
            idempotency_prefix=f"{prefix}-sweep",
        )
        assert swept_total == 4_000

        master_acc = await get_account(engine, master_id)
        assert master_acc.balance_minor == 4_000
        for sid in shard_ids:
            shard_acc = await get_account(engine, sid)
            assert shard_acc.balance_minor == 0

        recon = await run_reconciliation(engine)
        assert recon.is_balanced is True
    finally:
        await engine.dispose()


async def test_three_way_settlement_reconciliation_detects_all_break_types() -> None:
    settings = Settings()
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            sys_id = (
                await client.post(
                    "/v1/accounts",
                    json={
                        "external_ref": _uid("sys-set"),
                        "currency": "EUR",
                        "account_type": "system",
                    },
                )
            ).json()["id"]
            cust_id = (
                await client.post(
                    "/v1/accounts",
                    json={
                        "external_ref": _uid("cust-set"),
                        "currency": "EUR",
                        "account_type": "customer",
                    },
                )
            ).json()["id"]

            ref_match = _uid("psp-match")
            ref_mismatch = _uid("psp-mismatch")
            ref_missing_ext = _uid("psp-only-int")
            ref_missing_int = _uid("psp-only-ext")

            for ref, amt in (
                (ref_match, 10_000),
                (ref_mismatch, 20_000),
                (ref_missing_ext, 30_000),
            ):
                resp = await client.post(
                    "/v1/transfers",
                    headers={"Idempotency-Key": ref},
                    json={
                        "source_account_id": sys_id,
                        "dest_account_id": cust_id,
                        "currency": "EUR",
                        "amount_minor": amt,
                    },
                )
                assert resp.status_code == 201

            batch_ref = _uid("batch")
            recon_resp = await client.post(
                "/v1/reconciliation/settlement",
                json={
                    "batch_ref": batch_ref,
                    "records": [
                        {"external_tx_ref": ref_match, "currency": "EUR", "amount_minor": 10_000},
                        {
                            "external_tx_ref": ref_mismatch,
                            "currency": "EUR",
                            "amount_minor": 25_000,
                        },
                        {
                            "external_tx_ref": ref_missing_int,
                            "currency": "EUR",
                            "amount_minor": 40_000,
                        },
                    ],
                    "expected_internal_refs": [ref_missing_ext],
                },
            )
            assert recon_resp.status_code == 200
            body = recon_resp.json()
            assert body["matched_count"] == 1
            assert body["missing_internal_count"] == 1
            assert body["missing_external_count"] == 1
            assert body["amount_mismatch_count"] == 1

            async with app.state.rw_engine.connect() as conn:
                rows = (
                    (
                        await conn.execute(
                            text(
                                "SELECT break_type FROM reconciliation_breaks "
                                "WHERE batch_ref = :batch ORDER BY break_type"
                            ),
                            {"batch": batch_ref},
                        )
                    )
                    .scalars()
                    .all()
                )
            assert sorted(rows) == ["AMOUNT_MISMATCH", "MISSING_EXTERNAL", "MISSING_INTERNAL"]
