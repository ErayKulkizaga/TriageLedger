"""Pydantic v2 request and response schemas for ledger operations."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator


def _validate_iso_currency(value: str) -> str:
    cleaned = value.strip()
    if len(cleaned) != 3 or not cleaned.isalpha() or not cleaned.isupper():
        raise ValueError("Currency must be a 3-letter uppercase ISO 4217 code (e.g. EUR, USD, TRY)")
    return cleaned


class CreateAccountRequest(BaseModel):
    """Payload to open a customer or system ledger account."""

    external_ref: str = Field(min_length=1, max_length=64)
    currency: str = Field(min_length=3, max_length=3)
    account_type: Literal["customer", "system"] = "customer"

    @field_validator("currency")
    @classmethod
    def check_currency(cls, value: str) -> str:
        return _validate_iso_currency(value)


class AccountResponse(BaseModel):
    """Ledger account representation using integer minor units."""

    id: int
    external_ref: str
    account_type: Literal["customer", "system"]
    currency: str
    status: Literal["active", "frozen"]
    balance_minor: int
    held_minor: int = 0
    available_balance_minor: int
    created_at: datetime


class TransferRequest(BaseModel):
    """Idempotent double-entry transfer request."""

    source_account_id: int = Field(gt=0)
    dest_account_id: int = Field(gt=0)
    currency: str = Field(min_length=3, max_length=3)
    amount_minor: int = Field(gt=0)
    description: str = Field(default="", max_length=256)
    memo: str = Field(default="", max_length=512)

    @field_validator("currency")
    @classmethod
    def check_currency(cls, value: str) -> str:
        return _validate_iso_currency(value)


class TransferResponse(BaseModel):
    """Posted (or replayed) double-entry transfer receipt."""

    journal_entry_id: int
    idempotency_key: str
    currency: str
    amount_minor: int
    source_account_id: int
    dest_account_id: int
    source_balance_minor: int
    dest_balance_minor: int
    replayed: bool = False
    created_at: datetime


class ReconciliationMismatch(BaseModel):
    """Account-level drift between cached balance and append-only postings sum."""

    account_id: int
    cached_balance_minor: int
    postings_sum_minor: int
    drift_minor: int


class ReconciliationResponse(BaseModel):
    """Snapshot-isolated reconciliation report bounded by watermark posting ID."""

    run_id: int
    watermark_posting_id: int
    global_net_minor: int
    mismatched_accounts: int
    is_balanced: bool
    mismatches: list[ReconciliationMismatch]
    created_at: datetime


class CreateHoldRequest(BaseModel):
    """Request to reserve funds in a two-phase pending hold pending compliance triage."""

    source_account_id: int = Field(gt=0)
    dest_account_id: int = Field(gt=0)
    currency: str = Field(min_length=3, max_length=3)
    amount_minor: int = Field(gt=0)
    reason: str = Field(default="risk_hold", max_length=256)
    memo: str = Field(default="", max_length=512)

    @field_validator("currency")
    @classmethod
    def check_currency(cls, value: str) -> str:
        return _validate_iso_currency(value)


class ResolveHoldRequest(BaseModel):
    """Payload supplied by an analyst or HITL gate when capturing or voiding a hold."""

    actor: str = Field(default="compliance_analyst", min_length=1, max_length=128)
    reason: str = Field(default="", max_length=256)


class HoldResponse(BaseModel):
    """Two-phase pending/captured/voided hold state."""

    hold_id: int
    idempotency_key: str
    source_account_id: int
    dest_account_id: int
    currency: str
    amount_minor: int
    status: Literal["pending", "captured", "voided"]
    reason: str
    captured_journal_entry_id: int | None = None
    replayed: bool = False
    created_at: datetime
    resolved_at: datetime | None = None


class ExternalSettlementRecord(BaseModel):
    """Single settlement line reported by an external PSP / CAMT.053 statement."""

    external_tx_ref: str = Field(min_length=1, max_length=128)
    currency: str = Field(min_length=3, max_length=3)
    amount_minor: int = Field(gt=0)

    @field_validator("currency")
    @classmethod
    def check_currency(cls, value: str) -> str:
        return _validate_iso_currency(value)


class SettlementReconciliationRequest(BaseModel):
    """3-way reconciliation batch comparing external records against internal journal entries."""

    batch_ref: str = Field(min_length=1, max_length=64)
    records: list[ExternalSettlementRecord]
    expected_internal_refs: list[str] = Field(default_factory=list)


class SettlementBreakItem(BaseModel):
    """Single break discovered during external settlement reconciliation."""

    break_type: Literal["MISSING_INTERNAL", "MISSING_EXTERNAL", "AMOUNT_MISMATCH"]
    external_tx_ref: str
    journal_entry_id: int | None = None
    expected_amount_minor: int | None = None
    actual_amount_minor: int | None = None
    currency: str


class SettlementReconciliationResponse(BaseModel):
    """Summary of a 3-way external settlement reconciliation batch."""

    batch_ref: str
    matched_count: int
    missing_internal_count: int
    missing_external_count: int
    amount_mismatch_count: int
    breaks: list[SettlementBreakItem]


class EvaluatedTransferRequest(TransferRequest):
    """Hot-path transfer request evaluated in real time by ML + Sanctions before posting/holding."""

    counterparty_name: str = Field(default="", max_length=256)
    pass_through_ratio_1h: float = Field(default=0.0, ge=0.0, le=2.0)
    shared_device_account_degree: int = Field(default=1, ge=1)
    amount_zscore_30d: float = Field(default=0.0)
    hours_since_last_tx: float = Field(default=12.0, ge=0.0)
    is_new_beneficiary: int = Field(default=0, ge=0, le=1)
    is_new_device: int = Field(default=0, ge=0, le=1)
    micro_probe_count_1h: int = Field(default=0, ge=0)


class EvaluatedTransferResponse(BaseModel):
    """Outcome of an end-to-end risk-evaluated transfer (POSTED vs HELD_FOR_TRIAGE)."""

    outcome: Literal["POSTED", "HELD_FOR_TRIAGE"]
    idempotency_key: str
    risk_score: float
    routing_band: Literal["AUTO_APPROVE", "STEP_UP_SCA", "HOLD_FOR_TRIAGE"]
    sanctions_tier: Literal["BLOCK_SANCTIONS", "REVIEW_PEP", "CLEAR"]
    model_version: str
    scoring_latency_ms: float
    reason_codes: list[dict[str, object]]
    journal_entry_id: int | None = None
    hold_id: int | None = None
    alert_id: int | None = None
    replayed: bool = False
