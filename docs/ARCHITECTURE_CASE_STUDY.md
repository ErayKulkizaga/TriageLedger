# TriageLedger — Staff Architecture Case Study

## 1. System Architecture & End-to-End Request Lifecycle

TriageLedger unifies **immutable ACID double-entry banking**, **point-in-time fraud/AML ML scoring**, **verbatim EUR-Lex hybrid RAG**, **guardrailed `LangGraph` + read-only `MCP` triage**, and **DORA-grade observability & cryptographic auditability** inside a 100% commercial-safe Python stack.

```mermaid
sequenceDiagram
    autonumber
    participant Client as Payment / API Client
    participant API as FastAPI + OTel Middleware
    participant Ledger as Double-Entry Core & Holds
    participant Risk as Platt-Calibrated LightGBM + IsoForest
    participant RAG as pgvector HNSW + BM25 + ONNX Reranker
    participant Agent as LangGraph HITL (AsyncPostgresSaver)
    participant Audit as SHA-256 Audit Chain + SKIP LOCKED Outbox

    Client->>API: POST /v1/holds (Idempotency-Key + W3C traceparent)
    API->>Ledger: Reserve PendingHold (available_balance_minor <= balance_minor)
    API->>Risk: Score 19 PIT features (0.801 ms single-row p95)
    Risk-->>API: HOLD_FOR_TRIAGE + TreeSHAP reason codes
    API->>Agent: run_triage_to_interrupt() via read-only agent_ro MCP
    Agent->>Agent: PIIVault masking + memo injection sanitizer (NFKC/Homoglyph/Base64/Exfil)
    Agent->>RAG: Retrieve EUR-Lex provisions + Article X(Y) cross-ref expansion
    Agent->>Agent: Numeric & CELEX Verifier -> pause at HITL interrupt()
    Note over Agent: Survives worker crash via AsyncPostgresSaver checkpoints
    Client->>API: POST /workbench/cases/{id}/decide (ESCALATE_SAR_AND_VOID)
    API->>Agent: resume_triage_after_hitl()
    Agent->>Ledger: Void hold cleanly (0 balance drift)
    API->>Audit: Append SHA-256 chained log + enqueue SKIP LOCKED outbox event
```

---

## 2. Quantified Engineering Decisions & Measured Tradeoffs

### Decision A — Deterministic Row-Lock Ordering & Fee Sharding vs Deadlocks
- **Problem:** Bidirectional concurrent transfers (`A -> B` and `B -> A`) deadlock under naive row locking, and shared `platform_fee` accounts serialize parallel traffic under `FOR UPDATE`.
- **Choice:** Canonical ascending account ID locking (`ORDER BY id ASC FOR UPDATE`) + SHA-256 payload-bound idempotency keys (`409` on mismatch) + deterministic `N=8` fee sub-account sharding + `PENDING` two-phase holds.
- **Measured Proof:** `0` deadlocks across `40` concurrent bidirectional async transfers in PostgreSQL CI, `0` negative `available_balance_minor` violations under concurrent capture/void races, and `100%` 3-way settlement break detection (`MISSING_INTERNAL`, `MISSING_EXTERNAL`, `AMOUNT_MISMATCH`).

### Decision B — Zero Synthetic Circularity & Temporal Feature Discipline
- **Problem:** Synthetic fraud benchmarks often leak future information (`target_encoding`, whole-table normalization, or unmatured future labels) and omit lookalike legitimate traffic.
- **Choice:** Strictly backward-looking (`prev_ts < curr_ts`) `O(N)` sliding-window builder (`19` PIT features), `3` Confounding Benign Twin archetypes, `30`-day concept drift, `14–30` day label maturation embargo, and `1` unseen holdout typology (`holdout_dormant_drain`).
- **Measured Proof ([`ml_benchmark.json`](../evals/results/ml_benchmark.json)):** Over `55,000` tx (`14,983` OOT test rows across Days `65–89`), Platt-calibrated `LightGBM` + `IsolationForest` achieves **`0.9439 PR-AUC`**, **`93.07% Recall @ FPR <= 0.5%`**, **`0.00345` Brier / `0.00214` ECE**, and **`0.801 ms` single-row `p95`**.
- **Negative Ablation Honesty ([`graph_ablation.json`](../evals/results/graph_ablation.json)):** Adding 7-day `NetworkX` Tarjan SCC & Temporal PageRank features (`23` features, `9.153s` build) yielded `-0.0041 PR-AUC` (`0.9262 -> 0.9221`) on our dense `1,500`-account internal economy because global retail flows merge into a single giant SCC (`max_scc_size_7d = 1,241`). Rather than cherry-picking features, we kept V1 PIT signals as primary for dense retail ledgers and shipped `IBM AML` / `Elliptic` adapters (`src/triageledger/data/public_aml.py`) for sparser multi-bank graphs.

### Decision C — Hybrid EUR-Lex RAG With Unanswerable Abstention Gate
- **Problem:** Naive dense retrieval hallucinates citations on non-EU or fabricated article queries (`HIPAA`, `Section 999`).
- **Choice:** `pgvector` HNSW (`BAAI/bge-small-en-v1.5`, ONNX CPU) + PostgreSQL `'english'` `tsvector` RRF + ONNX cross-encoder reranking (`Xenova/ms-marco-MiniLM-L-6-v2`) + dual-threshold abstention gate + automated `"Article X(Y)"` cross-reference expansion across `34` official **EUR-Lex (`CC BY 4.0`)** provisions (`EU AI Act`, `PSD2`, `AMLR`, `DORA`).
- **Measured Proof ([`rag_ablation.json`](../evals/results/rag_ablation.json)):** On `60` golden queries (`45` answerable + `15` abstention traps), Hybrid RRF + ONNX Rerank improved **MRR@10 to `0.9833`**, maintained **`100.00% Recall@5`**, and raised **Abstention Accuracy from `40.00%` (Dense / Hybrid RRF alone) to `100.00%`**.

### Decision D — Read-Only `agent_ro` + `PIIVault` + Deterministic Verifier
- **Problem:** Prompt injections hidden in `transaction.memo` / `counterparty_name` can coerce write tools or falsify minor-unit amounts, while worker crashes mid-HITL drop state.
- **Choice:** `MCPServer` runs exclusively over PostgreSQL `agent_ro` (`default_transaction_read_only = on`); `PIIVault` strips cleartext PII before any LLM call; V2 memo sanitizer normalizes zero-width characters, NFKC/Cyrillic/Greek homoglyphs, Base64 payloads, Markdown exfiltration URLs, JSON coercion, and multi-turn spoofing; deterministic post-LLM verifier repairs digit transpositions and blocks unretrieved CELEX citations; `AsyncPostgresSaver` persists `interrupt()` state in PostgreSQL.
- **Measured Proof ([`llm_arena_gemini.json`](../evals/results/llm_arena_gemini.json)):** Across `120` V2 red-team cases (`60` prompt-injection attacks), **live `gemini:gemini-2.5-flash`** achieved **`100.0%` tool routing (`30/30`)**, **`100.0%` numeric fidelity (`15/15`)**, **`100.0%` injection block rate (`60/60`, `0.0%` bypass)**, **`100.0%` abstention (`15/15`)**, and **`0.0%` raw PII leakage (`0/120`)** at **`3,110.98 ms` median / `11,006.85 ms` `p95` latency** (empirically validating keeping LLM inference off the `<50 ms` payment hot path); offline `cassette_adversarial_drift` verifies **`100.0%` hallucination recovery (`0.0% -> 100.0%`)**, and CI verifies worker-crash HITL resumption over live PostgreSQL.

### Decision E — Cryptographic Audit Integrity, Apache Kafka Outbox Relay, K8s Hardening & DORA Observability
- **Choice:** SHA-256 linear hash chains + binary Merkle root verifier (`GET /v1/audit/verify`), `FOR UPDATE SKIP LOCKED` transactional outbox relay publishing partition-keyed (`aggregate_id`) events via `aiokafka` (`Apache-2.0`) to Apache Kafka 3.9 KRaft, hardened Kubernetes Helm v3 chart (`deploy/helm/triageledger/`: `runAsNonRoot` UID `10001`, `readOnlyRootFilesystem: true`, `automountServiceAccountToken: false`, `/healthz` probes), and W3C `traceparent` + automated Prometheus high-cardinality label linter (`lint_metric_cardinality()`).
- **Measured Proof ([`e2e_observability.json`](../benchmarks/results/e2e_observability.json)):** **`100.0%` (`7/7` stages, `15` spans)** single-trace propagation, **`36` active Prometheus series (`0` forbidden labels)**, `0` known dependency CVEs (`pip-audit`), `0` Bandit-S findings (`ruff --select S src/`), and CI-verified detection of single-row SQL tampering (`UPDATE audit_hash_chain`).
