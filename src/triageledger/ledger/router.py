"""FastAPI router exposing double-entry ledger and reconciliation endpoints."""

from fastapi import APIRouter, Header, HTTPException, Request, status

from triageledger.ledger.schemas import (
    AccountResponse,
    CreateAccountRequest,
    ReconciliationResponse,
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


@router.post("/reconciliation/run", response_model=ReconciliationResponse)
async def run_reconciliation_endpoint(request: Request) -> ReconciliationResponse:
    return await run_reconciliation(request.app.state.rw_engine)
