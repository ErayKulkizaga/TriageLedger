"""Two-phase pending hold lifecycle (reserve, capture, void) for compliance triage."""

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, Literal, cast

from sqlalchemy import insert, select, text
from sqlalchemy.ext.asyncio import AsyncEngine

from triageledger.db import AuditEvent
from triageledger.ledger.models import IdempotencyRecord, JournalEntry, PendingHold, Posting
from triageledger.ledger.schemas import CreateHoldRequest, HoldResponse
from triageledger.ledger.service import (
    AccountFrozenError,
    AccountNotFoundError,
    CurrencyMismatchError,
    HoldAlreadyResolvedError,
    HoldNotFoundError,
    IdempotencyConflictError,
    InsufficientFundsError,
    InvalidTransferError,
    compute_request_hash,
)


def _hold_to_response(row: Mapping[str, Any], *, replayed: bool = False) -> HoldResponse:
    captured_id = row.get("captured_journal_entry_id")
    return HoldResponse(
        hold_id=int(row["id"]),
        idempotency_key=str(row["idempotency_key"]),
        source_account_id=int(row["source_account_id"]),
        dest_account_id=int(row["dest_account_id"]),
        currency=str(row["currency"]),
        amount_minor=int(row["amount_minor"]),
        status=cast(Literal["pending", "captured", "voided"], row["status"]),
        reason=str(row["reason"]),
        captured_journal_entry_id=int(captured_id) if captured_id is not None else None,
        replayed=replayed,
        created_at=row["created_at"],
        resolved_at=row.get("resolved_at"),
    )


async def create_hold(
    engine: AsyncEngine,
    req: CreateHoldRequest,
    idempotency_key: str,
) -> HoldResponse:
    """Reserve funds in a pending hold without settling until compliance disposition."""
    if req.source_account_id == req.dest_account_id:
        raise InvalidTransferError("source_account_id and dest_account_id must differ")

    request_hash = compute_request_hash(req.model_dump())
    now = datetime.now(UTC)

    async with engine.begin() as conn:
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
                    "Idempotency-Key already used with a different hold payload"
                )
            cached = dict(existing["response_json"])
            cached["replayed"] = True
            return HoldResponse.model_validate(cached)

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
            raise CurrencyMismatchError("Account currencies must match hold currency")
        if str(source["status"]) != "active":
            raise AccountFrozenError(f"Source account {req.source_account_id} is frozen")
        if str(dest["status"]) != "active":
            raise AccountFrozenError(f"Destination account {req.dest_account_id} is frozen")

        source_available = int(source["balance_minor"]) - int(source["held_minor"])
        if str(source["account_type"]) != "system" and source_available < req.amount_minor:
            raise InsufficientFundsError(
                f"Account {req.source_account_id} has insufficient available balance "
                f"({source_available} < {req.amount_minor})"
            )

        hold_row = (
            (
                await conn.execute(
                    insert(PendingHold)
                    .values(
                        idempotency_key=idempotency_key,
                        source_account_id=req.source_account_id,
                        dest_account_id=req.dest_account_id,
                        currency=req.currency,
                        amount_minor=req.amount_minor,
                        status="pending",
                        reason=req.reason,
                        memo=req.memo,
                        created_at=now,
                    )
                    .returning(
                        PendingHold.id,
                        PendingHold.idempotency_key,
                        PendingHold.source_account_id,
                        PendingHold.dest_account_id,
                        PendingHold.currency,
                        PendingHold.amount_minor,
                        PendingHold.status,
                        PendingHold.reason,
                        PendingHold.captured_journal_entry_id,
                        PendingHold.created_at,
                        PendingHold.resolved_at,
                    )
                )
            )
            .mappings()
            .one()
        )

        await conn.execute(
            text("UPDATE accounts SET held_minor = held_minor + :amt WHERE id = :id"),
            {"amt": req.amount_minor, "id": req.source_account_id},
        )

        response = _hold_to_response(dict(hold_row), replayed=False)

        await conn.execute(
            insert(AuditEvent).values(
                event_type="hold_created",
                actor="ledger_api",
                payload_json={
                    "hold_id": response.hold_id,
                    "source_account_id": req.source_account_id,
                    "dest_account_id": req.dest_account_id,
                    "amount_minor": req.amount_minor,
                    "currency": req.currency,
                    "reason": req.reason,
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


async def capture_hold(
    engine: AsyncEngine,
    hold_id: int,
    actor: str = "compliance_analyst",
    reason: str = "",
) -> HoldResponse:
    """Capture a pending hold into balanced immutable double-entry postings."""
    now = datetime.now(UTC)

    async with engine.begin() as conn:
        hold_row = (
            (
                await conn.execute(
                    text(
                        "SELECT id, idempotency_key, source_account_id, dest_account_id, "
                        "currency, amount_minor, status, reason, memo, "
                        "captured_journal_entry_id, created_at, resolved_at "
                        "FROM pending_holds WHERE id = :hold_id FOR UPDATE"
                    ),
                    {"hold_id": hold_id},
                )
            )
            .mappings()
            .first()
        )
        if hold_row is None:
            raise HoldNotFoundError(f"Hold {hold_id} not found")
        if str(hold_row["status"]) != "pending":
            raise HoldAlreadyResolvedError(
                f"Hold {hold_id} already resolved with status '{hold_row['status']}'"
            )

        src_id = int(hold_row["source_account_id"])
        dst_id = int(hold_row["dest_account_id"])
        amount_minor = int(hold_row["amount_minor"])
        sorted_ids = sorted([src_id, dst_id])

        locked_accounts = (
            (
                await conn.execute(
                    text(
                        "SELECT id, account_type, status, balance_minor, held_minor "
                        "FROM accounts WHERE id = ANY(:ids) ORDER BY id ASC FOR UPDATE"
                    ),
                    {"ids": sorted_ids},
                )
            )
            .mappings()
            .all()
        )
        accounts_by_id = {int(row["id"]): row for row in locked_accounts}
        source = accounts_by_id[src_id]
        dest = accounts_by_id[dst_id]

        if str(source["status"]) != "active" or str(dest["status"]) != "active":
            raise AccountFrozenError("Cannot capture hold involving a frozen account")

        je_row = (
            (
                await conn.execute(
                    insert(JournalEntry)
                    .values(
                        idempotency_key=f"hold-capture:{hold_id}",
                        currency=str(hold_row["currency"]),
                        description=reason or str(hold_row["reason"]),
                        memo=str(hold_row["memo"]),
                        created_at=now,
                    )
                    .returning(JournalEntry.id)
                )
            )
            .mappings()
            .one()
        )
        je_id = int(je_row["id"])

        await conn.execute(
            insert(Posting),
            [
                {
                    "journal_entry_id": je_id,
                    "account_id": src_id,
                    "amount_minor": -amount_minor,
                    "created_at": now,
                },
                {
                    "journal_entry_id": je_id,
                    "account_id": dst_id,
                    "amount_minor": amount_minor,
                    "created_at": now,
                },
            ],
        )

        await conn.execute(
            text(
                "UPDATE accounts "
                "SET balance_minor = balance_minor - :amt, held_minor = held_minor - :amt "
                "WHERE id = :id"
            ),
            {"amt": amount_minor, "id": src_id},
        )
        await conn.execute(
            text("UPDATE accounts SET balance_minor = balance_minor + :amt WHERE id = :id"),
            {"amt": amount_minor, "id": dst_id},
        )

        updated = (
            (
                await conn.execute(
                    text(
                        "UPDATE pending_holds "
                        "SET status = 'captured', captured_journal_entry_id = :je_id, "
                        "resolved_at = :now "
                        "WHERE id = :hold_id "
                        "RETURNING id, idempotency_key, source_account_id, dest_account_id, "
                        "currency, amount_minor, status, reason, captured_journal_entry_id, "
                        "created_at, resolved_at"
                    ),
                    {"je_id": je_id, "now": now, "hold_id": hold_id},
                )
            )
            .mappings()
            .one()
        )

        await conn.execute(
            insert(AuditEvent).values(
                event_type="hold_captured",
                actor=actor,
                payload_json={
                    "hold_id": hold_id,
                    "journal_entry_id": je_id,
                    "amount_minor": amount_minor,
                    "reason": reason,
                },
                created_at=now,
            )
        )

    return _hold_to_response(dict(updated))


async def void_hold(
    engine: AsyncEngine,
    hold_id: int,
    actor: str = "compliance_analyst",
    reason: str = "",
) -> HoldResponse:
    """Release a pending hold without moving ledger balances."""
    now = datetime.now(UTC)

    async with engine.begin() as conn:
        hold_row = (
            (
                await conn.execute(
                    text(
                        "SELECT id, idempotency_key, source_account_id, dest_account_id, "
                        "currency, amount_minor, status, reason, captured_journal_entry_id, "
                        "created_at, resolved_at "
                        "FROM pending_holds WHERE id = :hold_id FOR UPDATE"
                    ),
                    {"hold_id": hold_id},
                )
            )
            .mappings()
            .first()
        )
        if hold_row is None:
            raise HoldNotFoundError(f"Hold {hold_id} not found")
        if str(hold_row["status"]) != "pending":
            raise HoldAlreadyResolvedError(
                f"Hold {hold_id} already resolved with status '{hold_row['status']}'"
            )

        src_id = int(hold_row["source_account_id"])
        amount_minor = int(hold_row["amount_minor"])

        await conn.execute(
            text("SELECT id FROM accounts WHERE id = :id FOR UPDATE"),
            {"id": src_id},
        )
        await conn.execute(
            text("UPDATE accounts SET held_minor = held_minor - :amt WHERE id = :id"),
            {"amt": amount_minor, "id": src_id},
        )

        updated = (
            (
                await conn.execute(
                    text(
                        "UPDATE pending_holds "
                        "SET status = 'voided', resolved_at = :now "
                        "WHERE id = :hold_id "
                        "RETURNING id, idempotency_key, source_account_id, dest_account_id, "
                        "currency, amount_minor, status, reason, captured_journal_entry_id, "
                        "created_at, resolved_at"
                    ),
                    {"now": now, "hold_id": hold_id},
                )
            )
            .mappings()
            .one()
        )

        await conn.execute(
            insert(AuditEvent).values(
                event_type="hold_voided",
                actor=actor,
                payload_json={
                    "hold_id": hold_id,
                    "amount_minor": amount_minor,
                    "reason": reason or str(hold_row["reason"]),
                },
                created_at=now,
            )
        )

    return _hold_to_response(dict(updated))
