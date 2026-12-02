# ADR 0003: Read-Only Agent Isolation, Deterministic Output Verification & HITL Gate

- **Status:** Accepted
- **Date:** 2026-12-02

## Context
Regulated financial institutions reject unconstrained ReAct chatbots for three reasons: (1) risk of unauthorized tool/database writes (**OWASP LLM06**), (2) indirect prompt injection inside user-supplied payment memos (**OWASP LLM01**), and (3) numeric/legal hallucinations in compliance reports (**OWASP LLM09**). Small 4B–8B open-weight models also exhibit elevated multi-turn schema drift in unconstrained loops.

## Decision
1. **Strict Hot-Path / Async Separation:** Real-time transfers and `LightGBM` scoring never invoke an LLM. The agent runs asynchronously only on queued `compliance_alerts`.
2. **Database-Layer Read-Only Enforcement:** Both the `LangGraph` (`1.2+`) workflow and the `MCPServer` (`mcp` `2.3+`) connect solely via PostgreSQL role `agent_ro` (`GRANT SELECT` + `default_transaction_read_only = on`).
3. **Bounded `StateGraph` + PII Vault + Untrusted Memo Isolation:** Replace open-ended ReAct loops with a deterministic state machine: `load_alert -> mask_pii_vault -> sanitize_untrusted_memos -> retrieve_regulations -> draft_case_disposition -> verify_numbers_and_citations -> interrupt() -> append_audit_log`.
4. **Deterministic Verifier & Human-in-the-Loop (`interrupt()`):** A pure Python verifier extracts every currency amount, transaction ID, and statutory article from the draft and asserts exact presence in the structured SQL/MCP tool traces before pausing at `LangGraph interrupt()` for human analyst sign-off.

## Consequences
- **Positive:** Eliminates money-movement risk by construction, guarantees `0%` unverified figures in final SAR drafts, and turns small-model vs. cloud-model accuracy gaps into a measurable benchmark.
- **Negative:** Less conversational flexibility for ad-hoc open-ended chitchat — which aligns with real bank L1/L2 alert-queue triage operations.
