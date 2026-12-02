"""SQLAlchemy 2.0 ORM model for risk-scored compliance alerts."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import BigInteger, CheckConstraint, DateTime, Float, ForeignKey, Index, String
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from triageledger.db import Base


class ComplianceAlert(Base):
    """Alert emitted by the real-time fraud/AML risk scorer for compliance triage."""

    __tablename__ = "compliance_alerts"
    __table_args__ = (
        CheckConstraint("risk_score >= 0.0 AND risk_score <= 1.0", name="risk_score_range"),
        CheckConstraint(
            "routing_band IN ('AUTO_APPROVE', 'STEP_UP_SCA', 'HOLD_FOR_TRIAGE')",
            name="routing_band_valid",
        ),
        CheckConstraint(
            "status IN ('open', 'in_review', 'approved_release', 'escalated_sar')",
            name="status_valid",
        ),
        Index("ix_compliance_alerts_status_score", "status", "risk_score"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    tx_ref: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    account_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    hold_id: Mapped[int | None] = mapped_column(
        BigInteger,
        ForeignKey("pending_holds.id", ondelete="RESTRICT"),
        nullable=True,
    )
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    routing_band: Mapped[str] = mapped_column(String(24), nullable=False)
    model_version: Mapped[str] = mapped_column(String(64), nullable=False)
    reason_codes_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB,
        nullable=False,
        default=list,
    )
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
