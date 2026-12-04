"""PostgreSQL integration tests for evaluated hot path (`POST /v1/transfers/evaluate`)."""

import os
import uuid

import pytest
from sqlalchemy import select

from triageledger.config import Settings
from triageledger.db import create_rw_engine
from triageledger.ledger.hot_path import evaluate_and_route_transfer
from triageledger.ledger.schemas import (
    CreateAccountRequest,
    EvaluatedTransferRequest,
    TransferRequest,
)
from triageledger.ledger.service import create_account, get_account, post_transfer
from triageledger.risk.models import ComplianceAlert

pytestmark = pytest.mark.skipif(
    os.getenv("RUN_DB_INTEGRATION_TESTS") != "1",
    reason="Set RUN_DB_INTEGRATION_TESTS=1 with PostgreSQL running.",
)


@pytest.mark.asyncio
async def test_hot_path_routes_low_risk_to_post_and_high_risk_to_hold_and_alert() -> None:
    engine = create_rw_engine(Settings().database_url)
    prefix = f"hp-{uuid.uuid4().hex[:8]}"
    try:
        treasury = await create_account(
            engine,
            CreateAccountRequest(
                external_ref=f"{prefix}-sys", currency="EUR", account_type="system"
            ),
        )
        alice = await create_account(
            engine,
            CreateAccountRequest(external_ref=f"{prefix}-alice", currency="EUR"),
        )
        bob = await create_account(
            engine,
            CreateAccountRequest(external_ref=f"{prefix}-bob", currency="EUR"),
        )
        await post_transfer(
            engine,
            TransferRequest(
                source_account_id=treasury.id,
                dest_account_id=alice.id,
                currency="EUR",
                amount_minor=2_000_000,
            ),
            idempotency_key=f"{prefix}-fund",
        )

        # 1. Benign transfer -> POSTED directly
        ok = await evaluate_and_route_transfer(
            engine,
            EvaluatedTransferRequest(
                source_account_id=alice.id,
                dest_account_id=bob.id,
                currency="EUR",
                amount_minor=5_000,
                counterparty_name="Nordic Bakery GmbH",
            ),
            idempotency_key=f"{prefix}-clean",
        )
        assert ok.outcome == "POSTED"
        assert ok.journal_entry_id is not None
        assert ok.hold_id is None

        # 2. High-risk + Sanctions hit -> HELD_FOR_TRIAGE + ComplianceAlert persisted
        held = await evaluate_and_route_transfer(
            engine,
            EvaluatedTransferRequest(
                source_account_id=alice.id,
                dest_account_id=bob.id,
                currency="EUR",
                amount_minor=910_000,
                counterparty_name="Mule Agregator Ltd",
                pass_through_ratio_1h=0.95,
                shared_device_account_degree=5,
            ),
            idempotency_key=f"{prefix}-sanctions",
        )
        assert held.outcome == "HELD_FOR_TRIAGE"
        assert held.hold_id is not None
        assert held.alert_id is not None
        assert held.sanctions_tier == "BLOCK_SANCTIONS"

        alice_after = await get_account(engine, alice.id)
        assert alice_after.held_minor == 910_000

        async with engine.connect() as conn:
            alert_row = (
                (
                    await conn.execute(
                        select(ComplianceAlert.hold_id, ComplianceAlert.routing_band).where(
                            ComplianceAlert.id == held.alert_id
                        )
                    )
                )
                .mappings()
                .one()
            )
            assert int(alert_row["hold_id"]) == held.hold_id
            assert str(alert_row["routing_band"]) == "HOLD_FOR_TRIAGE"
    finally:
        await engine.dispose()
