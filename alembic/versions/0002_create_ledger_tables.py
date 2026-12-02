"""Create double-entry ledger tables, immutability triggers, and zero-sum constraints.

Revision ID: 0002_create_ledger_tables
Revises: 0001_init_extensions_and_audit
Create Date: 2026-12-02 20:55:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0002_create_ledger_tables"
down_revision: str | Sequence[str] | None = "0001_init_extensions_and_audit"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "accounts",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("external_ref", sa.String(length=64), nullable=False),
        sa.Column("account_type", sa.String(length=16), nullable=False),
        sa.Column("currency", sa.String(length=3), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("balance_minor", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "account_type IN ('customer', 'system')",
            name=op.f("ck_accounts_account_type_valid"),
        ),
        sa.CheckConstraint(
            "status IN ('active', 'frozen')",
            name=op.f("ck_accounts_status_valid"),
        ),
        sa.CheckConstraint(
            "account_type = 'system' OR balance_minor >= 0",
            name=op.f("ck_accounts_customer_non_negative_balance"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_accounts")),
        sa.UniqueConstraint("external_ref", name=op.f("uq_accounts_external_ref")),
    )

    op.create_table(
        "journal_entries",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=True),
        sa.Column("currency", sa.String(length=3), nullable=False),
        sa.Column("description", sa.String(length=256), nullable=False),
        sa.Column("memo", sa.String(length=512), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_journal_entries")),
        sa.UniqueConstraint("idempotency_key", name=op.f("uq_journal_entries_idempotency_key")),
    )

    op.create_table(
        "postings",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("journal_entry_id", sa.BigInteger(), nullable=False),
        sa.Column("account_id", sa.BigInteger(), nullable=False),
        sa.Column("amount_minor", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "amount_minor <> 0",
            name=op.f("ck_postings_amount_minor_nonzero"),
        ),
        sa.ForeignKeyConstraint(
            ["account_id"],
            ["accounts.id"],
            name=op.f("fk_postings_account_id_accounts"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["journal_entry_id"],
            ["journal_entries.id"],
            name=op.f("fk_postings_journal_entry_id_journal_entries"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_postings")),
    )
    op.create_index(
        op.f("ix_postings_journal_entry_id"),
        "postings",
        ["journal_entry_id"],
        unique=False,
    )
    op.create_index(
        "ix_postings_account_id_id",
        "postings",
        ["account_id", "id"],
        unique=False,
    )

    op.create_table(
        "idempotency_records",
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("request_hash", sa.String(length=64), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column(
            "response_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("idempotency_key", name=op.f("pk_idempotency_records")),
    )

    op.create_table(
        "reconciliation_runs",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("watermark_posting_id", sa.BigInteger(), nullable=False),
        sa.Column("global_net_minor", sa.BigInteger(), nullable=False),
        sa.Column("mismatched_accounts", sa.Integer(), nullable=False),
        sa.Column(
            "details_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_reconciliation_runs")),
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_ledger_mutation()
        RETURNS TRIGGER AS $$
        BEGIN
            RAISE EXCEPTION 'Ledger table % is an immutable append-only record', TG_TABLE_NAME
                USING ERRCODE = '42501';
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_journal_entries_immutable
        BEFORE UPDATE OR DELETE ON journal_entries
        FOR EACH ROW EXECUTE FUNCTION prevent_ledger_mutation();
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_postings_immutable
        BEFORE UPDATE OR DELETE ON postings
        FOR EACH ROW EXECUTE FUNCTION prevent_ledger_mutation();
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION enforce_journal_zero_sum()
        RETURNS TRIGGER AS $$
        DECLARE
            total_net BIGINT;
            row_count INTEGER;
        BEGIN
            SELECT COALESCE(SUM(amount_minor), 0), COUNT(*)
            INTO total_net, row_count
            FROM postings
            WHERE journal_entry_id = NEW.journal_entry_id;

            IF row_count < 2 OR total_net <> 0 THEN
                RAISE EXCEPTION
                    'Journal entry % must have at least 2 postings summing to 0 (count=%, sum=%)',
                    NEW.journal_entry_id, row_count, total_net
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE CONSTRAINT TRIGGER trg_postings_zero_sum
        AFTER INSERT ON postings
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION enforce_journal_zero_sum();
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_postings_zero_sum ON postings")
    op.execute("DROP FUNCTION IF EXISTS enforce_journal_zero_sum()")
    op.execute("DROP TRIGGER IF EXISTS trg_postings_immutable ON postings")
    op.execute("DROP TRIGGER IF EXISTS trg_journal_entries_immutable ON journal_entries")
    op.execute("DROP FUNCTION IF EXISTS prevent_ledger_mutation()")

    op.drop_table("reconciliation_runs")
    op.drop_table("idempotency_records")
    op.drop_index("ix_postings_account_id_id", table_name="postings")
    op.drop_index(op.f("ix_postings_journal_entry_id"), table_name="postings")
    op.drop_table("postings")
    op.drop_table("journal_entries")
    op.drop_table("accounts")
