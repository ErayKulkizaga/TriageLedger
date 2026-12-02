"""Core immutable double-entry ledger business logic and reconciliation."""

import hashlib
import json
from datetime import UTC, datetime
from typing import Any, Literal, cast

from sqlalchemy import insert, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from triageledger.db import AuditEvent
from triageledger.ledger.models import (
    Account,
    IdempotencyRecord,
    JournalEntry,
    Posting,
    ReconciliationRun,
)
from triageledger.ledger.schemas import (
    AccountResponse,
    CreateAccountRequest,
    ReconciliationMismatch,
    ReconciliationResponse,
    TransferRequest,
    TransferResponse,
)


class LedgerError(Exception):
    """Base domain exception for ledger operations."""

    status_code: int = 400


class AccountNotFoundError(LedgerError):
    status_code = 404


class AccountAlreadyExistsError(LedgerError):
    status_code = 409


class IdempotencyConflictError(LedgerError):
    status_code = 409


class InsufficientFundsError(LedgerError):
    status_code = 422


class CurrencyMismatchError(LedgerError):
    status_code = 422


class InvalidTransferError(LedgerError):
    status_code = 422


class AccountFrozenError(LedgerError):
    status_code = 423


class HoldNotFoundError(LedgerError):
    status_code = 404


class HoldAlreadyResolvedError(LedgerError):
    status_code = 409


def compute_request_hash(payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hex digest of a canonical JSON payload."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _account_to_response(row: Any) -> AccountResponse:
    balance_minor = int(row["balance_minor"])
    held_minor = int(row.get("held_minor", 0))
    return AccountResponse(
        id=int(row["id"]),
        external_ref=str(row["external_ref"]),
        account_type=cast(Literal["customer", "system"], row["account_type"]),
        currency=str(row["currency"]),
        status=cast(Literal["active", "frozen"], row["status"]),
        balance_minor=balance_minor,
        held_minor=held_minor,
        available_balance_minor=balance_minor - held_minor,
        created_at=row["created_at"],
    )


async def create_account(engine: AsyncEngine, req: CreateAccountRequest) -> AccountResponse:
    """Open a new customer or system ledger account."""
    now = datetime.now(UTC)
    try:
        async with engine.begin() as conn:
            result = await conn.execute(
                insert(Account)
                .values(
                    external_ref=req.external_ref,
                    account_type=req.account_type,
                    currency=req.currency,
                    status="active",
                    balance_minor=0,
                    held_minor=0,
                    created_at=now,
                )
                .returning(
                    Account.id,
                    Account.external_ref,
                    Account.account_type,
                    Account.currency,
                    Account.status,
                    Account.balance_minor,
                    Account.held_minor,
                    Account.created_at,
                )
            )
            row = result.mappings().one()
            await conn.execute(
                insert(AuditEvent).values(
                    event_type="account_created",
                    actor="ledger_api",
                    payload_json={
                        "account_id": int(row["id"]),
                        "external_ref": req.external_ref,
                        "account_type": req.account_type,
                        "currency": req.currency,
                    },
                    created_at=now,
                )
            )
    except IntegrityError as exc:
        raise AccountAlreadyExistsError(
            f"Account with external_ref '{req.external_ref}' already exists"
        ) from exc

    return _account_to_response(row)


async def get_account(engine: AsyncEngine, account_id: int) -> AccountResponse:
    """Fetch an existing ledger account by primary key."""
    async with engine.connect() as conn:
        result = await conn.execute(
            select(
                Account.id,
                Account.external_ref,
                Account.account_type,
                Account.currency,
                Account.status,
                Account.balance_minor,
                Account.held_minor,
                Account.created_at,
            ).where(Account.id == account_id)
        )
        row = result.mappings().first()

    if row is None:
        raise AccountNotFoundError(f"Account {account_id} not found")
    return _account_to_response(row)


async def post_transfer(
    engine: AsyncEngine,
    req: TransferRequest,
    idempotency_key: str,
) -> TransferResponse:
    """Execute an idempotent, deadlock-free double-entry transfer inside one ACID transaction."""
    if req.source_account_id == req.dest_account_id:
        raise InvalidTransferError("source_account_id and dest_account_id must differ")

    request_hash = compute_request_hash(req.model_dump())
    now = datetime.now(UTC)

    async with engine.begin() as conn:
        # Serialize concurrent retries sharing the same Idempotency-Key.
        await conn.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
            {"key": idempotency_key},
        )

        existing = (
            (
                await conn.execute(
                    select(
                        IdempotencyRecord.request_hash,
                        IdempotencyRecord.response_json,
                    ).where(IdempotencyRecord.idempotency_key == idempotency_key)
                )
            )
            .mappings()
            .first()
        )

        if existing is not None:
            if str(existing["request_hash"]) != request_hash:
                raise IdempotencyConflictError(
                    "Idempotency-Key already used with a different request payload"
                )
            cached = dict(existing["response_json"])
            cached["replayed"] = True
            return TransferResponse.model_validate(cached)

        # Deterministic ascending ID lock order prevents circular 40P01 deadlocks.
        sorted_ids = sorted([req.source_account_id, req.dest_account_id])
        locked_rows = (
            (
                await conn.execute(
                    text(
                        "SELECT id, account_type, currency, status, balance_minor, held_minor "
                        "FROM accounts "
                        "WHERE id = ANY(:ids) "
                        "ORDER BY id ASC "
                        "FOR UPDATE"
                    ),
                    {"ids": sorted_ids},
                )
            )
            .mappings()
            .all()
        )
        accounts_by_id = {int(row["id"]): row for row in locked_rows}

        if req.source_account_id not in accounts_by_id:
            raise AccountNotFoundError(f"Source account {req.source_account_id} not found")
        if req.dest_account_id not in accounts_by_id:
            raise AccountNotFoundError(f"Destination account {req.dest_account_id} not found")

        source = accounts_by_id[req.source_account_id]
        dest = accounts_by_id[req.dest_account_id]

        if str(source["currency"]) != req.currency or str(dest["currency"]) != req.currency:
            raise CurrencyMismatchError("Account currencies must match transfer currency")

        if str(source["status"]) != "active":
            raise AccountFrozenError(f"Source account {req.source_account_id} is frozen")
        if str(dest["status"]) != "active":
            raise AccountFrozenError(f"Destination account {req.dest_account_id} is frozen")

        source_bal = int(source["balance_minor"])
        source_held = int(source["held_minor"])
        source_available = source_bal - source_held
        dest_bal = int(dest["balance_minor"])

        if str(source["account_type"]) != "system" and source_available < req.amount_minor:
            raise InsufficientFundsError(
                f"Account {req.source_account_id} has insufficient available balance "
                f"({source_available} < {req.amount_minor})"
            )

        journal_row = (
            (
                await conn.execute(
                    insert(JournalEntry)
                    .values(
                        idempotency_key=idempotency_key,
                        currency=req.currency,
                        description=req.description,
                        memo=req.memo,
                        created_at=now,
                    )
                    .returning(JournalEntry.id, JournalEntry.created_at)
                )
            )
            .mappings()
            .one()
        )
        journal_entry_id = int(journal_row["id"])

        await conn.execute(
            insert(Posting),
            [
                {
                    "journal_entry_id": journal_entry_id,
                    "account_id": req.source_account_id,
                    "amount_minor": -req.amount_minor,
                    "created_at": now,
                },
                {
                    "journal_entry_id": journal_entry_id,
                    "account_id": req.dest_account_id,
                    "amount_minor": req.amount_minor,
                    "created_at": now,
                },
            ],
        )

        new_source_bal = source_bal - req.amount_minor
        new_dest_bal = dest_bal + req.amount_minor

        await conn.execute(
            text("UPDATE accounts SET balance_minor = :bal WHERE id = :id"),
            {"bal": new_source_bal, "id": req.source_account_id},
        )
        await conn.execute(
            text("UPDATE accounts SET balance_minor = :bal WHERE id = :id"),
            {"bal": new_dest_bal, "id": req.dest_account_id},
        )

        response = TransferResponse(
            journal_entry_id=journal_entry_id,
            idempotency_key=idempotency_key,
            currency=req.currency,
            amount_minor=req.amount_minor,
            source_account_id=req.source_account_id,
            dest_account_id=req.dest_account_id,
            source_balance_minor=new_source_bal,
            dest_balance_minor=new_dest_bal,
            replayed=False,
            created_at=journal_row["created_at"],
        )

        await conn.execute(
            insert(AuditEvent).values(
                event_type="transfer_posted",
                actor="ledger_api",
                payload_json={
                    "journal_entry_id": journal_entry_id,
                    "source_account_id": req.source_account_id,
                    "dest_account_id": req.dest_account_id,
                    "amount_minor": req.amount_minor,
                    "currency": req.currency,
                },
                created_at=now,
            )
        )

        await conn.execute(
            insert(IdempotencyRecord).values(
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                status_code=201,
                response_json=response.model_dump(mode="json"),
                created_at=now,
            )
        )

    return response


async def run_reconciliation(engine: AsyncEngine) -> ReconciliationResponse:
    """Verify global zero-sum postings and account cache integrity under REPEATABLE READ."""
    async with engine.connect() as conn:
        await conn.execution_options(isolation_level="REPEATABLE READ")
        async with conn.begin():
            watermark_res = await conn.execute(
                text("SELECT COALESCE(MAX(id), 0) AS watermark FROM postings")
            )
            watermark = int(watermark_res.scalar_one())

            net_res = await conn.execute(
                text(
                    "SELECT COALESCE(SUM(amount_minor), 0) AS net_minor "
                    "FROM postings WHERE id <= :watermark"
                ),
                {"watermark": watermark},
            )
            global_net_minor = int(net_res.scalar_one())

            mismatch_rows = (
                (
                    await conn.execute(
                        text(
                            "SELECT "
                            "  a.id AS account_id, "
                            "  a.balance_minor AS cached_balance_minor, "
                            "  COALESCE(SUM(p.amount_minor), 0) AS postings_sum_minor "
                            "FROM accounts a "
                            "LEFT JOIN postings p "
                            "  ON p.account_id = a.id AND p.id <= :watermark "
                            "GROUP BY a.id, a.balance_minor "
                            "HAVING a.balance_minor <> COALESCE(SUM(p.amount_minor), 0) "
                            "ORDER BY a.id ASC"
                        ),
                        {"watermark": watermark},
                    )
                )
                .mappings()
                .all()
            )

    mismatches = [
        ReconciliationMismatch(
            account_id=int(row["account_id"]),
            cached_balance_minor=int(row["cached_balance_minor"]),
            postings_sum_minor=int(row["postings_sum_minor"]),
            drift_minor=int(row["cached_balance_minor"]) - int(row["postings_sum_minor"]),
        )
        for row in mismatch_rows
    ]
    is_balanced = global_net_minor == 0 and len(mismatches) == 0
    now = datetime.now(UTC)

    async with engine.begin() as rw_conn:
        run_row = (
            (
                await rw_conn.execute(
                    insert(ReconciliationRun)
                    .values(
                        watermark_posting_id=watermark,
                        global_net_minor=global_net_minor,
                        mismatched_accounts=len(mismatches),
                        details_json={
                            "is_balanced": is_balanced,
                            "mismatches": [m.model_dump() for m in mismatches],
                        },
                        created_at=now,
                    )
                    .returning(ReconciliationRun.id, ReconciliationRun.created_at)
                )
            )
            .mappings()
            .one()
        )

    return ReconciliationResponse(
        run_id=int(run_row["id"]),
        watermark_posting_id=watermark,
        global_net_minor=global_net_minor,
        mismatched_accounts=len(mismatches),
        is_balanced=is_balanced,
        mismatches=mismatches,
        created_at=run_row["created_at"],
    )
