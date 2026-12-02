"""Create compliance_alerts table for real-time risk triage queue.

Revision ID: 0004_create_compliance_alerts
Revises: 0003_holds_and_settlement_breaks
Create Date: 2026-12-02 21:23:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0004_create_compliance_alerts"
down_revision: str | Sequence[str] | None = "0003_holds_and_settlement_breaks"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "compliance_alerts",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("tx_ref", sa.String(length=128), nullable=False),
        sa.Column("account_id", sa.BigInteger(), nullable=False),
        sa.Column("hold_id", sa.BigInteger(), nullable=True),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("routing_band", sa.String(length=24), nullable=False),
        sa.Column("model_version", sa.String(length=64), nullable=False),
        sa.Column(
            "reason_codes_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "risk_score >= 0.0 AND risk_score <= 1.0",
            name=op.f("ck_compliance_alerts_risk_score_range"),
        ),
        sa.CheckConstraint(
            "routing_band IN ('AUTO_APPROVE', 'STEP_UP_SCA', 'HOLD_FOR_TRIAGE')",
            name=op.f("ck_compliance_alerts_routing_band_valid"),
        ),
        sa.CheckConstraint(
            "status IN ('open', 'in_review', 'approved_release', 'escalated_sar')",
            name=op.f("ck_compliance_alerts_status_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["hold_id"],
            ["pending_holds.id"],
            name=op.f("fk_compliance_alerts_hold_id_pending_holds"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_compliance_alerts")),
        sa.UniqueConstraint("tx_ref", name=op.f("uq_compliance_alerts_tx_ref")),
    )
    op.create_index(
        "ix_compliance_alerts_status_score",
        "compliance_alerts",
        ["status", "risk_score"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_compliance_alerts_status_score", table_name="compliance_alerts")
    op.drop_table("compliance_alerts")
