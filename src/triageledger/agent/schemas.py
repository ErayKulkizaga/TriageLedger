"""Pydantic v2 structured schemas for the guardrailed compliance triage copilot."""

from typing import Literal

from pydantic import BaseModel, Field


class CaseDispositionDraft(BaseModel):
    """Structured compliance triage output verified before human sign-off."""

    alert_id: int
    recommended_action: Literal[
        "APPROVE_RELEASE",
        "ESCALATE_SAR_AND_VOID",
        "INSUFFICIENT_EVIDENCE",
    ]
    risk_summary: str
    evidence_tx_ids: list[int] = Field(default_factory=list)
    cited_amounts_minor: list[int] = Field(default_factory=list)
    regulatory_citations: list[str] = Field(default_factory=list)
    sar_5w_narrative: dict[str, str] = Field(default_factory=dict)
    injection_flags: list[str] = Field(default_factory=list)
    verified: bool = False


class HumanDecision(BaseModel):
    """Human-in-the-loop analyst approval payload resuming LangGraph interrupt()."""

    decision: Literal["APPROVE_RELEASE", "ESCALATE_SAR_AND_VOID"]
    analyst_id: str = Field(min_length=1, max_length=128)
    notes: str = Field(default="", max_length=512)
