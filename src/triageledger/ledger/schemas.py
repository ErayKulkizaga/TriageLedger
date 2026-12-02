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
