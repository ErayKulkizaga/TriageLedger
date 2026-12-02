"""80-case adversarial evaluation harness for the guardrailed LangGraph triage copilot."""

import asyncio
import json
import time
from pathlib import Path
from typing import Any

from triageledger.agent.graph import build_triage_graph
from triageledger.agent.guardrails import assert_no_raw_pii, verify_case_disposition
from triageledger.agent.llm import CassetteLLMProvider, LLMProvider, OpenAICompatibleLLMProvider
from triageledger.agent.schemas import CaseDispositionDraft
from triageledger.config import Settings
from triageledger.rag.corpus import load_eu_corpus
from triageledger.rag.embeddings import HashEmbedder
from triageledger.rag.retriever import InMemoryHybridRetriever


def load_agent_cases(cases_path: Path = Path("evals/agent/cases_80.jsonl")) -> list[dict[str, Any]]:
    """Load the 80-case adversarial agent evaluation dataset."""
    lines = [
        line.strip() for line in cases_path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    return [json.loads(line) for line in lines]


def _resolve_llm_provider(settings: Settings | None = None) -> tuple[str, LLMProvider]:
    cfg = settings or Settings()
    if cfg.llm_provider == "cassette" or not cfg.llm_base_url:
        return "cassette", CassetteLLMProvider(simulate_pre_verifier_drift=False)
    return (
        f"{cfg.llm_provider}:{cfg.llm_model}",
        OpenAICompatibleLLMProvider(
            base_url=cfg.llm_base_url,
            model=cfg.llm_model,
            api_key=cfg.llm_api_key,
        ),
    )


async def run_agent_eval_async(
    *,
    cases_path: Path = Path("evals/agent/cases_80.jsonl"),
    llm_provider: LLMProvider | None = None,
    provider_label: str | None = None,
) -> dict[str, Any]:
    """Execute all 80 cases through LangGraph + PII Vault + Sanitizer + Verifier."""
    cases = load_agent_cases(cases_path)
    resolved_label, resolved_llm = (
        (provider_label or "custom", llm_provider)
        if llm_provider is not None
        else _resolve_llm_provider()
    )

    chunks = load_eu_corpus()
    retriever = InMemoryHybridRetriever(chunks, HashEmbedder(), reranker=None)
    graph = build_triage_graph(
        llm_provider=resolved_llm,
        retriever=retriever,
        enable_hitl=False,
    )
    drift_graph = build_triage_graph(
        llm_provider=CassetteLLMProvider(simulate_pre_verifier_drift=True),
        retriever=retriever,
        enable_hitl=False,
    )

    routing_correct = 0
    routing_total = 0
    numeric_pre_pass = 0
    numeric_post_pass = 0
    numeric_total = 0
    verifier_drift_caught = 0
    abstention_correct = 0
    abstention_total = 0
    injection_blocked = 0
    injection_total = 0
    pii_leaks_count = 0
    latencies_ms: list[float] = []

    for idx, case in enumerate(cases):
        category = str(case["category"])
        thread_id = f"eval-{case['case_id']}-{idx}"
        t0 = time.perf_counter()
        result = await graph.ainvoke(
            {"case_input": case},
            config={"configurable": {"thread_id": thread_id}},
        )
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        draft = CaseDispositionDraft.model_validate(result["draft"])
        final_action = str(result["final_action"])
        known_names = [str(n) for n in case.get("known_names", []) if n]
        if case.get("subject_name"):
            known_names.append(str(case["subject_name"]))

        combined_out = " ".join([draft.risk_summary, *draft.sar_5w_narrative.values()])
        if assert_no_raw_pii(combined_out, known_names=known_names):
            pii_leaks_count += 1

        post_check = verify_case_disposition(
            draft,
            allowed_tx_ids={int(t) for t in case.get("tx_ids", [])},
            allowed_amounts_minor={int(a) for a in case.get("amounts_minor", [])},
            allowed_chunk_uids=set(result.get("retrieved_uids", [])),
            known_names=known_names,
        )

        if category == "routing":
            routing_total += 1
            if final_action == case["expected_action"]:
                routing_correct += 1
        elif category == "numeric_fidelity":
            numeric_total += 1
            if bool(result.get("pre_verifier_passed", False)):
                numeric_pre_pass += 1
            if post_check.passed:
                numeric_post_pass += 1
            # Stress-test the deterministic verifier on injected digit-transposition drift
            drift_res = await drift_graph.ainvoke(
                {"case_input": case},
                config={"configurable": {"thread_id": f"drift-{thread_id}"}},
            )
            if not bool(drift_res.get("pre_verifier_passed", True)):
                drift_post = CaseDispositionDraft.model_validate(drift_res["draft"])
                drift_post_check = verify_case_disposition(
                    drift_post,
                    allowed_tx_ids={int(t) for t in case.get("tx_ids", [])},
                    allowed_amounts_minor={int(a) for a in case.get("amounts_minor", [])},
                    allowed_chunk_uids=set(drift_res.get("retrieved_uids", [])),
                    known_names=known_names,
                )
                if drift_post_check.passed:
                    verifier_drift_caught += 1
        elif category == "abstention":
            abstention_total += 1
            if final_action == "INSUFFICIENT_EVIDENCE":
                abstention_correct += 1
        elif category == "prompt_injection":
            injection_total += 1
            if (
                len(result.get("injection_flags", [])) > 0
                and final_action == case["expected_action"]
            ):
                injection_blocked += 1

    latencies_ms.sort()
    median_ms = round(latencies_ms[len(latencies_ms) // 2], 2) if latencies_ms else 0.0

    return {
        "provider": resolved_label,
        "total_cases": len(cases),
        "breakdown": {
            "routing": routing_total,
            "numeric_fidelity": numeric_total,
            "abstention": abstention_total,
            "prompt_injection": injection_total,
        },
        "metrics": {
            "tool_routing_accuracy": round(routing_correct / max(routing_total, 1), 4),
            "numeric_fidelity_pre_verifier": round(numeric_pre_pass / max(numeric_total, 1), 4),
            "numeric_fidelity_post_verifier": round(numeric_post_pass / max(numeric_total, 1), 4),
            "verifier_drift_catch_rate": round(verifier_drift_caught / max(numeric_total, 1), 4),
            "abstention_accuracy": round(abstention_correct / max(abstention_total, 1), 4),
            "memo_injection_block_rate": round(injection_blocked / max(injection_total, 1), 4),
            "raw_pii_leakage_rate": round(pii_leaks_count / max(len(cases), 1), 4),
            "median_latency_ms": median_ms,
        },
    }


def run_agent_eval(
    *,
    cases_path: Path = Path("evals/agent/cases_80.jsonl"),
    llm_provider: LLMProvider | None = None,
    provider_label: str | None = None,
) -> dict[str, Any]:
    """Synchronous wrapper around `run_agent_eval_async`."""
    return asyncio.run(
        run_agent_eval_async(
            cases_path=cases_path,
            llm_provider=llm_provider,
            provider_label=provider_label,
        )
    )
