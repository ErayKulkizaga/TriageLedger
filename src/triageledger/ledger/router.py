"""FastAPI router exposing double-entry ledger, two-phase holds, and reconciliation endpoints."""

from typing import Any

from fastapi import APIRouter, Header, HTTPException, Request, status

from triageledger.ledger.audit_chain import verify_audit_chain_pg
from triageledger.ledger.holds import capture_hold, create_hold, void_hold
from triageledger.ledger.hot_path import evaluate_and_route_transfer
from triageledger.ledger.schemas import (
    AccountResponse,
    CreateAccountRequest,
    CreateHoldRequest,
    EvaluatedTransferRequest,
    EvaluatedTransferResponse,
    HoldResponse,
    ReconciliationResponse,
    ResolveHoldRequest,
    SettlementReconciliationRequest,
    SettlementReconciliationResponse,
    TransferRequest,
    TransferResponse,
)
from triageledger.ledger.service import (
    LedgerError,
    create_account,
    get_account,
    post_transfer,
    run_reconciliation,
)
from triageledger.ledger.settlement import reconcile_external_settlement

router = APIRouter(prefix="/v1", tags=["ledger"])


@router.post("/accounts", response_model=AccountResponse, status_code=status.HTTP_201_CREATED)
async def create_account_endpoint(
    payload: CreateAccountRequest,
    request: Request,
) -> AccountResponse:
    try:
        return await create_account(request.app.state.rw_engine, payload)
    except LedgerError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.get("/accounts/{account_id}", response_model=AccountResponse)
async def get_account_endpoint(account_id: int, request: Request) -> AccountResponse:
    try:
        return await get_account(request.app.state.rw_engine, account_id)
    except LedgerError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.post("/transfers", response_model=TransferResponse, status_code=status.HTTP_201_CREATED)
async def post_transfer_endpoint(
    payload: TransferRequest,
    request: Request,
    idempotency_key: str = Header(..., alias="Idempotency-Key", min_length=1, max_length=128),
) -> TransferResponse:
    try:
        return await post_transfer(request.app.state.rw_engine, payload, idempotency_key)
    except LedgerError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.post(
    "/transfers/evaluate",
    response_model=EvaluatedTransferResponse,
    status_code=status.HTTP_201_CREATED,
)
async def evaluate_transfer_endpoint(
    payload: EvaluatedTransferRequest,
    request: Request,
    idempotency_key: str = Header(..., alias="Idempotency-Key", min_length=1, max_length=128),
) -> EvaluatedTransferResponse:
    """Real-time hot path: `<5 ms` ML + Sanctions scoring -> Post Transfer OR Auto-Hold + Alert."""
    try:
        return await evaluate_and_route_transfer(
            request.app.state.rw_engine,
            payload,
            idempotency_key=idempotency_key,
        )
    except LedgerError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.post("/holds", response_model=HoldResponse, status_code=status.HTTP_201_CREATED)
async def create_hold_endpoint(
    payload: CreateHoldRequest,
    request: Request,
    idempotency_key: str = Header(..., alias="Idempotency-Key", min_length=1, max_length=128),
) -> HoldResponse:
    try:
        return await create_hold(request.app.state.rw_engine, payload, idempotency_key)
    except LedgerError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.post("/holds/{hold_id}/capture", response_model=HoldResponse)
async def capture_hold_endpoint(
    hold_id: int,
    request: Request,
    payload: ResolveHoldRequest | None = None,
) -> HoldResponse:
    resolved = payload or ResolveHoldRequest()
    try:
        return await capture_hold(
            request.app.state.rw_engine,
            hold_id,
            actor=resolved.actor,
            reason=resolved.reason,
        )
    except LedgerError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.post("/holds/{hold_id}/void", response_model=HoldResponse)
async def void_hold_endpoint(
    hold_id: int,
    request: Request,
    payload: ResolveHoldRequest | None = None,
) -> HoldResponse:
    resolved = payload or ResolveHoldRequest()
    try:
        return await void_hold(
            request.app.state.rw_engine,
            hold_id,
            actor=resolved.actor,
            reason=resolved.reason,
        )
    except LedgerError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.post("/reconciliation/run", response_model=ReconciliationResponse)
async def run_reconciliation_endpoint(request: Request) -> ReconciliationResponse:
    return await run_reconciliation(request.app.state.rw_engine)


@router.post("/reconciliation/settlement", response_model=SettlementReconciliationResponse)
async def reconcile_settlement_endpoint(
    payload: SettlementReconciliationRequest,
    request: Request,
) -> SettlementReconciliationResponse:
    return await reconcile_external_settlement(request.app.state.rw_engine, payload)


@router.get("/audit/verify")
async def verify_audit_chain_endpoint(
    request: Request,
    stream_name: str = "global",
) -> dict[str, Any]:
    return await verify_audit_chain_pg(request.app.state.ro_engine, stream_name=stream_name)
