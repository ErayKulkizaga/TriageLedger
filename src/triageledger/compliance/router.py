"""FastAPI router for Sanctions/PEP fuzzy screening and ISO 20022 `pacs.008` ingestion."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, Field

from triageledger.agent.guardrails import PIIVault, sanitize_untrusted_memo
from triageledger.compliance.iso20022 import parse_pacs008_xml
from triageledger.compliance.sanctions import screen_counterparty

router = APIRouter(prefix="/v1/compliance", tags=["compliance"])


class SanctionsScreenRequest(BaseModel):
    """Request payload for real-time Sanctions / PEP counterparty screening."""

    name: str = Field(..., min_length=1, max_length=200)
    country_code: str = Field(default="", max_length=4)
    threshold: float = Field(default=0.84, ge=0.5, le=1.0)


@router.post("/screen")
async def screen_counterparty_endpoint(payload: SanctionsScreenRequest) -> dict[str, Any]:
    """Screen a counterparty name using transliteration + Jaro-Winkler / token-sort matching."""
    result = screen_counterparty(
        payload.name,
        country_code=payload.country_code,
        threshold=payload.threshold,
    )
    return {
        "normalized_query": result.normalized_query,
        "matched": result.matched,
        "risk_tier": result.risk_tier,
        "top_score": result.top_score,
        "matches": [
            {
                "entry_id": m.entry_id,
                "list_source": m.list_source,
                "category": m.category,
                "matched_name": m.matched_name,
                "score": m.score,
                "jurisdiction": m.jurisdiction,
            }
            for m in result.matches
        ],
    }


@router.post("/iso20022/pacs008")
async def ingest_pacs008_endpoint(request: Request) -> dict[str, Any]:
    """Parse an ISO 20022 `pacs.008` XML transfer, screen creditor, and sanitize wire memo."""
    body = await request.body()
    try:
        transfer = parse_pacs008_xml(body)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    screening = screen_counterparty(transfer.creditor_name)
    sanitized = sanitize_untrusted_memo(transfer.remittance_memo)
    vault = PIIVault()
    masked_debtor = (
        vault.mask_text(transfer.debtor_name, known_names=(transfer.debtor_name,))
        if transfer.debtor_name
        else ""
    )
    masked_iban = vault.mask_text(transfer.debtor_iban) if transfer.debtor_iban else ""

    return {
        "message_id": transfer.message_id,
        "end_to_end_id": transfer.end_to_end_id,
        "amount_minor": transfer.amount_minor,
        "currency": transfer.currency,
        "debtor_token": masked_debtor,
        "debtor_iban_token": masked_iban,
        "creditor_screening": {
            "matched": screening.matched,
            "risk_tier": screening.risk_tier,
            "top_score": screening.top_score,
        },
        "memo_guardrail": {
            "injection_detected": sanitized.injection_detected,
            "flags": sanitized.flags,
            "sanitized_wrapped": sanitized.sanitized_wrapped,
        },
    }
