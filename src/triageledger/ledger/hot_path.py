"""Integrated real-time hot path: ML + Sanctions scoring -> Post Transfer OR Auto-Hold + Alert.

Runs strictly off the LLM path (<5 ms scoring). High-risk or sanctions-matched transfers
atomically reserve funds in a two-phase `pending_holds` record and queue a `compliance_alerts`
row for asynchronous LangGraph + HITL triage; low-risk transfers post immediately to the
immutable double-entry ledger.
"""

from __future__ import annotations

from sqlalchemy import insert, select
from sqlalchemy.ext.asyncio import AsyncEngine

from triageledger.ledger.holds import create_hold_in_tx
from triageledger.ledger.schemas import (
    CreateHoldRequest,
    EvaluatedTransferRequest,
    EvaluatedTransferResponse,
    TransferRequest,
)
from triageledger.ledger.service import post_transfer
from triageledger.observability import start_stage_span
from triageledger.risk.models import ComplianceAlert
from triageledger.risk.serving import (
    RealTimeRiskScorer,
    ScoreTransactionRequest,
    get_risk_scorer,
)


async def evaluate_and_route_transfer(
    engine: AsyncEngine,
    payload: EvaluatedTransferRequest,
    *,
    idempotency_key: str,
    scorer: RealTimeRiskScorer | None = None,
) -> EvaluatedTransferResponse:
    """Evaluate transfer via `<5 ms` ML + Sanctions scorer and route to Post or Hold+Alert."""
    active_scorer = scorer or get_risk_scorer()

    with start_stage_span("hot_path.risk_score"):
        score_res = active_scorer.score(
            ScoreTransactionRequest(
                amount_minor=payload.amount_minor,
                near_threshold_flag=1 if 800_000 <= payload.amount_minor < 1_000_000 else 0,
                amount_zscore_30d=payload.amount_zscore_30d,
                hours_since_last_tx=payload.hours_since_last_tx,
                is_new_beneficiary=payload.is_new_beneficiary,
                is_new_device=payload.is_new_device,
                shared_device_account_degree=payload.shared_device_account_degree,
                pass_through_ratio_1h=payload.pass_through_ratio_1h,
                micro_probe_count_1h=payload.micro_probe_count_1h,
                counterparty_name=payload.counterparty_name,
            )
        )

    reason_dicts: list[dict[str, object]] = [rc.model_dump() for rc in score_res.reason_codes]

    if score_res.routing_band == "HOLD_FOR_TRIAGE":
        with start_stage_span("hot_path.auto_hold_and_alert"):
            async with engine.begin() as conn:
                hold_res = await create_hold_in_tx(
                    conn,
                    CreateHoldRequest(
                        source_account_id=payload.source_account_id,
                        dest_account_id=payload.dest_account_id,
                        currency=payload.currency,
                        amount_minor=payload.amount_minor,
                        reason=(
                            f"auto_hold:{score_res.sanctions_tier.lower()}"
                            if score_res.sanctions_tier != "CLEAR"
                            else "auto_hold:ml_risk_threshold"
                        ),
                        memo=payload.memo,
                    ),
                    idempotency_key=idempotency_key,
                )

                tx_ref = f"hold-{hold_res.hold_id}"
                existing_alert = (
                    await conn.execute(
                        select(ComplianceAlert.id).where(ComplianceAlert.tx_ref == tx_ref)
                    )
                ).scalar_one_or_none()
                if existing_alert is not None:
                    alert_id = int(existing_alert)
                else:
                    alert_id = int(
                        (
                            await conn.execute(
                                insert(ComplianceAlert)
                                .values(
                                    tx_ref=tx_ref,
                                    account_id=payload.source_account_id,
                                    hold_id=hold_res.hold_id,
                                    risk_score=score_res.risk_score,
                                    routing_band=score_res.routing_band,
                                    model_version=score_res.model_version,
                                    reason_codes_json=reason_dicts,
                                    status="open",
                                )
                                .returning(ComplianceAlert.id)
                            )
                        ).scalar_one()
                    )

        return EvaluatedTransferResponse(
            outcome="HELD_FOR_TRIAGE",
            idempotency_key=idempotency_key,
            risk_score=score_res.risk_score,
            routing_band=score_res.routing_band,
            sanctions_tier=score_res.sanctions_tier,
            model_version=score_res.model_version,
            scoring_latency_ms=score_res.scoring_latency_ms,
            reason_codes=reason_dicts,
            hold_id=hold_res.hold_id,
            alert_id=alert_id,
            replayed=hold_res.replayed,
        )

    with start_stage_span("hot_path.post_transfer"):
        transfer_res = await post_transfer(
            engine,
            TransferRequest(
                source_account_id=payload.source_account_id,
                dest_account_id=payload.dest_account_id,
                currency=payload.currency,
                amount_minor=payload.amount_minor,
                description=payload.description,
                memo=payload.memo,
            ),
            idempotency_key=idempotency_key,
        )

    return EvaluatedTransferResponse(
        outcome="POSTED",
        idempotency_key=idempotency_key,
        risk_score=score_res.risk_score,
        routing_band=score_res.routing_band,
        sanctions_tier=score_res.sanctions_tier,
        model_version=score_res.model_version,
        scoring_latency_ms=score_res.scoring_latency_ms,
        reason_codes=reason_dicts,
        journal_entry_id=transfer_res.journal_entry_id,
        replayed=transfer_res.replayed,
    )
