"""Add held_minor to accounts and create pending_holds and reconciliation_breaks.

Revision ID: 0003_holds_and_settlement_breaks
Revises: 0002_create_ledger_tables
Create Date: 2026-12-02 21:08:00
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0003_holds_and_settlement_breaks"
down_revision: str | Sequence[str] | None = "0002_create_ledger_tables"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "accounts",
        sa.Column("held_minor", sa.BigInteger(), nullable=False, server_default="0"),
    )
    op.create_check_constraint(
        "held_minor_non_negative",
        "accounts",
        "held_minor >= 0",
    )
    op.create_check_constraint(
        "customer_non_negative_available",
        "accounts",
        "account_type = 'system' OR (balance_minor - held_minor) >= 0",
    )

    op.create_table(
        "pending_holds",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("source_account_id", sa.BigInteger(), nullable=False),
        sa.Column("dest_account_id", sa.BigInteger(), nullable=False),
        sa.Column("currency", sa.String(length=3), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.String(length=256), nullable=False),
        sa.Column("memo", sa.String(length=512), nullable=False),
        sa.Column("captured_journal_entry_id", sa.BigInteger(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "amount_minor > 0",
            name=op.f("ck_pending_holds_amount_minor_positive"),
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'captured', 'voided')",
            name=op.f("ck_pending_holds_status_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["captured_journal_entry_id"],
            ["journal_entries.id"],
            name=op.f("fk_pending_holds_captured_journal_entry_id_journal_entries"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["dest_account_id"],
            ["accounts.id"],
            name=op.f("fk_pending_holds_dest_account_id_accounts"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_account_id"],
            ["accounts.id"],
            name=op.f("fk_pending_holds_source_account_id_accounts"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_pending_holds")),
        sa.UniqueConstraint("idempotency_key", name=op.f("uq_pending_holds_idempotency_key")),
    )
    op.create_index(
        "ix_pending_holds_source_status",
        "pending_holds",
        ["source_account_id", "status"],
        unique=False,
    )

    op.create_table(
        "reconciliation_breaks",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("batch_ref", sa.String(length=64), nullable=False),
        sa.Column("break_type", sa.String(length=32), nullable=False),
        sa.Column("external_tx_ref", sa.String(length=128), nullable=False),
        sa.Column("journal_entry_id", sa.BigInteger(), nullable=True),
        sa.Column("expected_amount_minor", sa.BigInteger(), nullable=True),
        sa.Column("actual_amount_minor", sa.BigInteger(), nullable=True),
        sa.Column("currency", sa.String(length=3), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "break_type IN ('MISSING_INTERNAL', 'MISSING_EXTERNAL', 'AMOUNT_MISMATCH')",
            name=op.f("ck_reconciliation_breaks_break_type_valid"),
        ),
        sa.CheckConstraint(
            "status IN ('open', 'resolved')",
            name=op.f("ck_reconciliation_breaks_status_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["journal_entry_id"],
            ["journal_entries.id"],
            name=op.f("fk_reconciliation_breaks_journal_entry_id_journal_entries"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_reconciliation_breaks")),
    )
    op.create_index(
        "ix_reconciliation_breaks_batch_type",
        "reconciliation_breaks",
        ["batch_ref", "break_type"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_reconciliation_breaks_batch_type", table_name="reconciliation_breaks")
    op.drop_table("reconciliation_breaks")

    op.drop_index("ix_pending_holds_source_status", table_name="pending_holds")
    op.drop_table("pending_holds")

    op.drop_constraint(
        op.f("ck_accounts_customer_non_negative_available"),
        "accounts",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_accounts_held_minor_non_negative"),
        "accounts",
        type_="check",
    )
    op.drop_column("accounts", "held_minor")
