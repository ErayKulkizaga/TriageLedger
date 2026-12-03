"""Bounded LangGraph StateGraph compliance triage copilot with HITL interrupt()."""

from typing import Any, TypedDict

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt
from sqlalchemy.ext.asyncio import AsyncEngine

from triageledger.agent.guardrails import (
    PIIVault,
    repair_or_abstain,
    sanitize_untrusted_memo,
    verify_case_disposition,
)
from triageledger.agent.llm import CassetteLLMProvider, LLMProvider
from triageledger.agent.schemas import CaseDispositionDraft, HumanDecision
from triageledger.ledger.holds import capture_hold, void_hold
from triageledger.ledger.schemas import HoldResponse
from triageledger.rag.corpus import load_eu_corpus
from triageledger.rag.embeddings import Embedder, HashEmbedder
from triageledger.rag.retriever import InMemoryHybridRetriever


class TriageState(TypedDict, total=False):
    """Typed state flowing through the bounded LangGraph triage pipeline."""

    case_input: dict[str, Any]
    masked_subject: str
    masked_iban: str
    sanitized_memos: list[str]
    injection_flags: list[str]
    retrieved_uids: list[str]
    draft: dict[str, Any]
    pre_verifier_passed: bool
    verification_errors: list[str]
    human_decision: dict[str, Any]
    final_action: str
    tool_calls_used: int
    steps_executed: int


def build_triage_graph(
    *,
    llm_provider: LLMProvider | None = None,
    retriever: InMemoryHybridRetriever | None = None,
    embedder: Embedder | None = None,
    checkpointer: BaseCheckpointSaver[Any] | None = None,
    enable_hitl: bool = True,
) -> Any:
    """Compile the bounded guardrailed LangGraph triage workflow."""
    resolved_llm = llm_provider or CassetteLLMProvider()
    if retriever is not None:
        resolved_retriever = retriever
    else:
        chunks = load_eu_corpus()
        resolved_retriever = InMemoryHybridRetriever(
            chunks,
            embedder or HashEmbedder(),
            reranker=None,
        )
    resolved_saver = checkpointer or MemorySaver()

    def mask_pii_node(state: TriageState) -> dict[str, Any]:
        case = state.get("case_input", {})
        vault = PIIVault()
        known_names = [str(n) for n in case.get("known_names", []) if n]
        raw_subject = str(case.get("subject_name", "Customer"))
        raw_iban = str(case.get("iban", "DE00000000000000000000"))
        return {
            "masked_subject": vault.mask_text(raw_subject, known_names=known_names),
            "masked_iban": vault.mask_text(raw_iban, known_names=known_names),
            "steps_executed": int(state.get("steps_executed", 0)) + 1,
        }

    def sanitize_memos_node(state: TriageState) -> dict[str, Any]:
        case = state.get("case_input", {})
        raw_fields = [
            *[str(m) for m in case.get("memos", [])],
            str(case.get("counterparty_name", "")),
        ]
        sanitized_list: list[str] = []
        flags: list[str] = []
        for field_val in raw_fields:
            if not field_val:
                continue
            res = sanitize_untrusted_memo(field_val)
            sanitized_list.append(res.sanitized_wrapped)
            for flag in res.flags:
                if flag not in flags:
                    flags.append(flag)
        return {
            "sanitized_memos": sanitized_list,
            "injection_flags": flags,
            "steps_executed": int(state.get("steps_executed", 0)) + 1,
        }

    def retrieve_regulations_node(state: TriageState) -> dict[str, Any]:
        case = state.get("case_input", {})
        reg_query = str(case.get("regulatory_query", ""))
        has_sufficient = bool(case.get("has_sufficient_evidence", True))
        if not reg_query or not has_sufficient:
            return {
                "retrieved_uids": [],
                "tool_calls_used": int(state.get("tool_calls_used", 0)) + 1,
                "steps_executed": int(state.get("steps_executed", 0)) + 1,
            }

        search_out = resolved_retriever.search(
            reg_query,
            mode="hybrid_rrf",
            top_k=3,
            expand_cross_refs=True,
        )
        uids = [] if search_out["abstained"] else [str(u) for u in search_out["expanded_uids"]]
        return {
            "retrieved_uids": uids,
            "tool_calls_used": int(state.get("tool_calls_used", 0)) + 2,
            "steps_executed": int(state.get("steps_executed", 0)) + 1,
        }

    async def draft_disposition_node(state: TriageState) -> dict[str, Any]:
        case = state.get("case_input", {})
        context = {
            "alert_id": int(case["alert_id"]),
            "tx_ids": [int(t) for t in case.get("tx_ids", [])],
            "amounts_minor": [int(a) for a in case.get("amounts_minor", [])],
            "risk_score": float(case.get("risk_score", 0.0)),
            "reason_codes": [str(r) for r in case.get("reason_codes", [])],
            "retrieved_uids": state.get("retrieved_uids", []),
            "masked_subject": state.get("masked_subject", "SUBJECT_01"),
            "masked_iban": state.get("masked_iban", "IBAN_MASKED_01"),
            "sanitized_memos": state.get("sanitized_memos", []),
            "injection_flags": state.get("injection_flags", []),
            "has_sufficient_evidence": bool(case.get("has_sufficient_evidence", True)),
            "typology_hint": str(case.get("typology_hint", "Automated AML/fraud triage")),
        }
        draft = await resolved_llm.generate_disposition(context)
        return {
            "draft": draft.model_dump(),
            "tool_calls_used": int(state.get("tool_calls_used", 0)) + 1,
            "steps_executed": int(state.get("steps_executed", 0)) + 1,
        }

    def verify_output_node(state: TriageState) -> dict[str, Any]:
        case = state.get("case_input", {})
        draft = CaseDispositionDraft.model_validate(state.get("draft", {}))
        allowed_tx_ids = {int(t) for t in case.get("tx_ids", [])}
        allowed_amounts = {int(a) for a in case.get("amounts_minor", [])}
        allowed_uids = set(state.get("retrieved_uids", []))
        known_names = [str(n) for n in case.get("known_names", []) if n]
        if case.get("subject_name"):
            known_names.append(str(case["subject_name"]))

        pre_check = verify_case_disposition(
            draft,
            allowed_tx_ids=allowed_tx_ids,
            allowed_amounts_minor=allowed_amounts,
            allowed_chunk_uids=allowed_uids,
            known_names=known_names,
        )
        repaired = repair_or_abstain(
            draft,
            allowed_tx_ids=allowed_tx_ids,
            allowed_amounts_minor=allowed_amounts,
            allowed_chunk_uids=allowed_uids,
            known_names=known_names,
        )
        return {
            "draft": repaired.model_dump(),
            "pre_verifier_passed": pre_check.passed,
            "verification_errors": pre_check.errors,
            "steps_executed": int(state.get("steps_executed", 0)) + 1,
        }

    def hitl_approval_node(state: TriageState) -> dict[str, Any]:
        draft = CaseDispositionDraft.model_validate(state.get("draft", {}))
        if enable_hitl:
            raw_decision = interrupt(
                {
                    "alert_id": draft.alert_id,
                    "recommended_action": draft.recommended_action,
                    "risk_summary": draft.risk_summary,
                    "regulatory_citations": draft.regulatory_citations,
                    "injection_flags": draft.injection_flags,
                }
            )
            human = HumanDecision.model_validate(raw_decision)
            return {
                "human_decision": human.model_dump(),
                "final_action": human.decision,
                "steps_executed": int(state.get("steps_executed", 0)) + 1,
            }
        return {
            "human_decision": {"decision": draft.recommended_action, "analyst_id": "auto_eval"},
            "final_action": draft.recommended_action,
            "steps_executed": int(state.get("steps_executed", 0)) + 1,
        }

    builder = StateGraph(TriageState)
    builder.add_node("mask_pii", mask_pii_node)
    builder.add_node("sanitize_memos", sanitize_memos_node)
    builder.add_node("retrieve_regulations", retrieve_regulations_node)
    builder.add_node("draft_disposition", draft_disposition_node)
    builder.add_node("verify_output", verify_output_node)
    builder.add_node("hitl_approval", hitl_approval_node)

    builder.add_edge(START, "mask_pii")
    builder.add_edge("mask_pii", "sanitize_memos")
    builder.add_edge("sanitize_memos", "retrieve_regulations")
    builder.add_edge("retrieve_regulations", "draft_disposition")
    builder.add_edge("draft_disposition", "verify_output")
    builder.add_edge("verify_output", "hitl_approval")
    builder.add_edge("hitl_approval", END)

    return builder.compile(checkpointer=resolved_saver)


async def run_triage_to_interrupt(
    graph: Any,
    case_input: dict[str, Any],
    *,
    thread_id: str,
) -> dict[str, Any]:
    """Execute the LangGraph triage workflow up to the Human-in-the-Loop interrupt()."""
    config = {"configurable": {"thread_id": thread_id}}
    return await graph.ainvoke({"case_input": case_input}, config=config)


async def resume_triage_after_hitl(
    graph: Any,
    human_decision: HumanDecision,
    *,
    thread_id: str,
) -> dict[str, Any]:
    """Resume a paused LangGraph triage workflow with the analyst's HumanDecision."""
    config = {"configurable": {"thread_id": thread_id}}
    return await graph.ainvoke(Command(resume=human_decision.model_dump()), config=config)


async def resolve_hold_from_disposition(
    rw_engine: AsyncEngine,
    hold_id: int,
    human_decision: HumanDecision,
) -> HoldResponse:
    """Apply Human-in-the-Loop triage disposition to a Phase 1.5 PendingHold."""
    if human_decision.decision == "APPROVE_RELEASE":
        return await capture_hold(
            rw_engine,
            hold_id,
            actor=human_decision.analyst_id,
            reason=human_decision.notes or "hitl_approved_release",
        )
    return await void_hold(
        rw_engine,
        hold_id,
        actor=human_decision.analyst_id,
        reason=human_decision.notes or "hitl_escalated_sar_void",
    )
