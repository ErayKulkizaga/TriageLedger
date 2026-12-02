"""SQLAlchemy 2.0 ORM models for the immutable double-entry ledger."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from triageledger.db import Base


class Account(Base):
    """Customer or system ledger account with integer minor-unit balance cache."""

    __tablename__ = "accounts"
    __table_args__ = (
        CheckConstraint("account_type IN ('customer', 'system')", name="account_type_valid"),
        CheckConstraint("status IN ('active', 'frozen')", name="status_valid"),
        CheckConstraint(
            "account_type = 'system' OR balance_minor >= 0",
            name="customer_non_negative_balance",
        ),
        CheckConstraint("held_minor >= 0", name="held_minor_non_negative"),
        CheckConstraint(
            "account_type = 'system' OR (balance_minor - held_minor) >= 0",
            name="customer_non_negative_available",
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    external_ref: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    account_type: Mapped[str] = mapped_column(String(16), nullable=False, default="customer")
    currency: Mapped[str] = mapped_column(String(3), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    balance_minor: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    held_minor: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class JournalEntry(Base):
    """Immutable parent record grouping zero-sum double-entry postings."""

    __tablename__ = "journal_entries"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    idempotency_key: Mapped[str | None] = mapped_column(String(128), nullable=True, unique=True)
    currency: Mapped[str] = mapped_column(String(3), nullable=False)
    description: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    memo: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class Posting(Base):
    """Immutable debit (< 0) or credit (> 0) line item in minor currency units."""

    __tablename__ = "postings"
    __table_args__ = (
        CheckConstraint("amount_minor <> 0", name="amount_minor_nonzero"),
        Index("ix_postings_account_id_id", "account_id", "id"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    journal_entry_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("journal_entries.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    account_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("accounts.id", ondelete="RESTRICT"),
        nullable=False,
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class IdempotencyRecord(Base):
    """Stores request payload SHA-256 hashes and cached responses for safe retries."""

    __tablename__ = "idempotency_records"

    idempotency_key: Mapped[str] = mapped_column(String(128), primary_key=True)
    request_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, nullable=False)
    response_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class ReconciliationRun(Base):
    """Snapshot-isolated reconciliation audit record bounded by a posting watermark."""

    __tablename__ = "reconciliation_runs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    watermark_posting_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    global_net_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    mismatched_accounts: Mapped[int] = mapped_column(Integer, nullable=False)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class PendingHold(Base):
    """Two-phase fund reservation awaiting compliance capture or void disposition."""

    __tablename__ = "pending_holds"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount_minor_positive"),
        CheckConstraint("status IN ('pending', 'captured', 'voided')", name="status_valid"),
        Index("ix_pending_holds_source_status", "source_account_id", "status"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    source_account_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("accounts.id", ondelete="RESTRICT"),
        nullable=False,
    )
    dest_account_id: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("accounts.id", ondelete="RESTRICT"),
        nullable=False,
    )
    currency: Mapped[str] = mapped_column(String(3), nullable=False)
    amount_minor: Mapped[int] = mapped_column(BigInteger, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    reason: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    memo: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    captured_journal_entry_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey("journal_entries.id", ondelete="RESTRICT"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ReconciliationBreak(Base):
    """Discrepancy surfaced during 3-way external PSP settlement reconciliation."""

    __tablename__ = "reconciliation_breaks"
    __table_args__ = (
        CheckConstraint(
            "break_type IN ('MISSING_INTERNAL', 'MISSING_EXTERNAL', 'AMOUNT_MISMATCH')",
            name="break_type_valid",
        ),
        CheckConstraint("status IN ('open', 'resolved')", name="status_valid"),
        Index("ix_reconciliation_breaks_batch_type", "batch_ref", "break_type"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    batch_ref: Mapped[str] = mapped_column(String(64), nullable=False)
    break_type: Mapped[str] = mapped_column(String(32), nullable=False)
    external_tx_ref: Mapped[str] = mapped_column(String(128), nullable=False)
    journal_entry_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey("journal_entries.id", ondelete="RESTRICT"),
        nullable=True,
    )
    expected_amount_minor: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    actual_amount_minor: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    currency: Mapped[str] = mapped_column(String(3), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="open")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
