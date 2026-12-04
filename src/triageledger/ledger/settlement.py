"""3-way external PSP / CAMT.053 settlement reconciliation and break classification."""

import csv
import io
from datetime import UTC, datetime

from sqlalchemy import insert, text
from sqlalchemy.ext.asyncio import AsyncEngine

from triageledger.compliance.iso20022 import Camt053Statement, parse_camt053_xml
from triageledger.ledger.models import ReconciliationBreak
from triageledger.ledger.schemas import (
    ExternalSettlementRecord,
    SettlementBreakItem,
    SettlementReconciliationRequest,
    SettlementReconciliationResponse,
)


def parse_settlement_csv(csv_text: str) -> list[ExternalSettlementRecord]:
    """Parse external settlement CSV rows (`external_tx_ref,currency,amount_minor`)."""
    stripped = csv_text.strip()
    if not stripped:
        return []
    reader = csv.DictReader(io.StringIO(stripped))
    records: list[ExternalSettlementRecord] = []
    for row in reader:
        records.append(
            ExternalSettlementRecord(
                external_tx_ref=str(row["external_tx_ref"]).strip(),
                currency=str(row["currency"]).strip(),
                amount_minor=int(str(row["amount_minor"]).strip()),
            )
        )
    return records


def camt053_to_settlement_records(
    statement: Camt053Statement | bytes | str,
) -> list[ExternalSettlementRecord]:
    """Convert an ISO 20022 `camt.053` XML statement into 3-way reconciliation records."""
    parsed = statement if isinstance(statement, Camt053Statement) else parse_camt053_xml(statement)
    return [
        ExternalSettlementRecord(
            external_tx_ref=entry.end_to_end_id,
            currency=entry.currency,
            amount_minor=entry.amount_minor,
        )
        for entry in parsed.entries
    ]


async def reconcile_external_settlement(
    engine: AsyncEngine,
    req: SettlementReconciliationRequest,
) -> SettlementReconciliationResponse:
    """Reconcile external settlement items against posted internal journal entries."""
    external_by_ref = {rec.external_tx_ref: rec for rec in req.records}
    all_refs = sorted(set(external_by_ref.keys()) | set(req.expected_internal_refs))

    internal_by_ref: dict[str, tuple[int, str, int]] = {}
    if all_refs:
        async with engine.connect() as conn:
            await conn.execution_options(isolation_level="REPEATABLE READ")
            async with conn.begin():
                rows = (
                    (
                        await conn.execute(
                            text(
                                "SELECT "
                                "  je.id AS journal_entry_id, "
                                "  je.idempotency_key AS external_tx_ref, "
                                "  je.currency AS currency, "
                                "  COALESCE(SUM(CASE WHEN p.amount_minor > 0 "
                                "    THEN p.amount_minor ELSE 0 END), 0) AS amount_minor "
                                "FROM journal_entries je "
                                "JOIN postings p ON p.journal_entry_id = je.id "
                                "WHERE je.idempotency_key = ANY(:refs) "
                                "GROUP BY je.id, je.idempotency_key, je.currency"
                            ),
                            {"refs": all_refs},
                        )
                    )
                    .mappings()
                    .all()
                )
                for row in rows:
                    ref = str(row["external_tx_ref"])
                    internal_by_ref[ref] = (
                        int(row["journal_entry_id"]),
                        str(row["currency"]),
                        int(row["amount_minor"]),
                    )

    matched_count = 0
    missing_internal_count = 0
    missing_external_count = 0
    amount_mismatch_count = 0
    breaks: list[SettlementBreakItem] = []

    for ref in all_refs:
        ext = external_by_ref.get(ref)
        internal = internal_by_ref.get(ref)

        if ext is not None and internal is None:
            missing_internal_count += 1
            breaks.append(
                SettlementBreakItem(
                    break_type="MISSING_INTERNAL",
                    external_tx_ref=ref,
                    journal_entry_id=None,
                    expected_amount_minor=ext.amount_minor,
                    actual_amount_minor=None,
                    currency=ext.currency,
                )
            )
        elif ext is None and internal is not None:
            je_id, internal_cur, internal_amt = internal
            missing_external_count += 1
            breaks.append(
                SettlementBreakItem(
                    break_type="MISSING_EXTERNAL",
                    external_tx_ref=ref,
                    journal_entry_id=je_id,
                    expected_amount_minor=None,
                    actual_amount_minor=internal_amt,
                    currency=internal_cur,
                )
            )
        elif ext is not None and internal is not None:
            je_id, internal_cur, internal_amt = internal
            if ext.amount_minor != internal_amt or ext.currency != internal_cur:
                amount_mismatch_count += 1
                breaks.append(
                    SettlementBreakItem(
                        break_type="AMOUNT_MISMATCH",
                        external_tx_ref=ref,
                        journal_entry_id=je_id,
                        expected_amount_minor=ext.amount_minor,
                        actual_amount_minor=internal_amt,
                        currency=ext.currency,
                    )
                )
            else:
                matched_count += 1

    if breaks:
        now = datetime.now(UTC)
        async with engine.begin() as rw_conn:
            await rw_conn.execute(
                insert(ReconciliationBreak),
                [
                    {
                        "batch_ref": req.batch_ref,
                        "break_type": item.break_type,
                        "external_tx_ref": item.external_tx_ref,
                        "journal_entry_id": item.journal_entry_id,
                        "expected_amount_minor": item.expected_amount_minor,
                        "actual_amount_minor": item.actual_amount_minor,
                        "currency": item.currency,
                        "status": "open",
                        "created_at": now,
                    }
                    for item in breaks
                ],
            )

    return SettlementReconciliationResponse(
        batch_ref=req.batch_ref,
        matched_count=matched_count,
        missing_internal_count=missing_internal_count,
        missing_external_count=missing_external_count,
        amount_mismatch_count=amount_mismatch_count,
        breaks=breaks,
    )
