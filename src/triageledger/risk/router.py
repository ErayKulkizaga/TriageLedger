"""FastAPI router exposing compliance alert queue endpoints."""

from datetime import datetime
from typing import Any, Literal, cast

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel
from sqlalchemy import select

from triageledger.risk.models import ComplianceAlert
from triageledger.risk.serving import (
    ScoreTransactionRequest,
    ScoreTransactionResponse,
    get_risk_scorer,
)

router = APIRouter(prefix="/v1", tags=["risk"])


@router.post("/risk/score", response_model=ScoreTransactionResponse)
async def score_transaction_endpoint(
    payload: ScoreTransactionRequest,
) -> ScoreTransactionResponse:
    """Real-time (<5 ms) calibrated ML + Sanctions risk scoring endpoint (zero LLM calls)."""
    return get_risk_scorer().score(payload)


class ComplianceAlertResponse(BaseModel):
    """Serialized compliance alert queued by the fraud/AML risk engine."""

    id: int
    tx_ref: str
    account_id: int
    hold_id: int | None
    risk_score: float
    routing_band: Literal["AUTO_APPROVE", "STEP_UP_SCA", "HOLD_FOR_TRIAGE"]
    model_version: str
    reason_codes_json: list[dict[str, Any]]
    status: Literal["open", "in_review", "approved_release", "escalated_sar"]
    created_at: datetime


@router.get("/alerts", response_model=list[ComplianceAlertResponse])
async def list_alerts_endpoint(
    request: Request,
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[ComplianceAlertResponse]:
    stmt = (
        select(
            ComplianceAlert.id,
            ComplianceAlert.tx_ref,
            ComplianceAlert.account_id,
            ComplianceAlert.hold_id,
            ComplianceAlert.risk_score,
            ComplianceAlert.routing_band,
            ComplianceAlert.model_version,
            ComplianceAlert.reason_codes_json,
            ComplianceAlert.status,
            ComplianceAlert.created_at,
        )
        .order_by(ComplianceAlert.risk_score.desc(), ComplianceAlert.id.desc())
        .limit(limit)
    )
    if status_filter is not None:
        stmt = stmt.where(ComplianceAlert.status == status_filter)

    async with request.app.state.rw_engine.connect() as conn:
        rows = (await conn.execute(stmt)).mappings().all()

    return [
        ComplianceAlertResponse(
            id=int(r["id"]),
            tx_ref=str(r["tx_ref"]),
            account_id=int(r["account_id"]),
            hold_id=int(r["hold_id"]) if r["hold_id"] is not None else None,
            risk_score=float(r["risk_score"]),
            routing_band=cast(
                Literal["AUTO_APPROVE", "STEP_UP_SCA", "HOLD_FOR_TRIAGE"],
                r["routing_band"],
            ),
            model_version=str(r["model_version"]),
            reason_codes_json=list(r["reason_codes_json"]),
            status=cast(
                Literal["open", "in_review", "approved_release", "escalated_sar"],
                r["status"],
            ),
            created_at=r["created_at"],
        )
        for r in rows
    ]
