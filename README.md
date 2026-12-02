# TriageLedger: Immutable Double-Entry Ledger & Guardrailed FinCrime Triage Copilot

> Auditable payment ledger, point-in-time fraud/AML risk scoring, and read-only LangGraph + MCP case investigation copilot designed for regulated banking workflows (**EU AI Act Annex III 5(b)**, **PSD2/AMLR**, **DORA**, and **Turkish BDDK Art. 25** data-residency profiles).

[![CI](https://github.com/ErayKulkizaga/TriageLedger/actions/workflows/ci.yml/badge.svg)](https://github.com/ErayKulkizaga/TriageLedger/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)](PROJECT_PLAN.md)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/ErayKulkizaga/TriageLedger)

> **Status:** **Phases 0 & 1 complete** (`15` unit, property-based, and live `pgvector/pgvector:pg16` concurrency/trigger tests passing on GitHub Actions CI). Currently advancing into **Phase 1.5–6** ([PROJECT_PLAN.md](PROJECT_PLAN.md)). Measured benchmark placeholders (`X%`, `N`, `P ms`) below will be populated strictly from reproducible scripts in `benchmarks/` and `evals/` as each phase ships.

---

## 1. Problem & Why This Exists

Bank and fintech financial-crime teams face two simultaneous failures:
1. **Alert Queue Overload (`85%–95%` False Positives):** Naive velocity/amount rules flag legitimate payroll batches and marketplace payouts alongside real mule rings, burning compliance analyst capacity.
2. **Unsafe GenAI Wrappers:** Generic "chat with your database/PDF" wrappers fail regulated banking reviews because of **excessive agency** (write-capable tools), **PII egress** to external endpoints, **hallucinated currency amounts**, and **indirect prompt injection** hidden inside attacker-controlled payment memo fields.

**TriageLedger** solves both by separating a **deterministic `<50ms` payment & ML scoring hot path** from an **asynchronous, strictly read-only `LangGraph` + `Model Context Protocol (MCP)` investigation copilot**:
- **Immutable Double-Entry Ledger & Two-Phase Holds:** `BIGINT` minor-unit postings (`SUM(postings) == 0`), database-enforced append-only triggers, deadlock-free `ORDER BY id ASC FOR UPDATE`, SHA-256 payload-hashed `Idempotency-Key` (`409 Conflict` on mismatch), `REPEATABLE READ` + 3-way settlement reconciliation, two-phase pending/posted holds, and sharded hot-account contention benchmarking.
- **Leakage-Free Fraud / AML Risk Engine:** Point-in-time (`tx_ts' < tx_ts`) SQL velocity and shared-device/counterparty graph features across `50,000+` multi-agent transactions, calibrated `LightGBM` + `IsolationForest` with 3-band cost-sensitive routing (`AUTO_APPROVE`, `STEP_UP_SCA`, `HOLD_FOR_TRIAGE`), `TreeSHAP` compliance reason codes, **confounding benign twins**, temporal drift (`PSI`), and an **unseen holdout typology**.
- **Guardrailed Case Triage & Regulatory Copilot:** Investigates flagged `compliance_alerts` using a PostgreSQL `SELECT`-only role (`agent_ro`), tokenizes PII prior to LLM inference, retrieves hierarchical **EUR-Lex** clauses (`pgvector` HNSW + PostgreSQL `tsvector` Reciprocal Rank Fusion + ONNX cross-encoder reranking), blocks indirect prompt injection in payment memos, deterministically verifies every cited amount/ID/article against tool outputs, and pauses at a **`LangGraph interrupt()` Human-in-the-Loop gate** before appending an auditable Case Disposition / SAR draft.

---

## 2. Architecture

```text
+-----------------------------------------------------------------------------------+
|                        TriageLedger Architecture (Python 3.12+)                   |
+-----------------------------------------------------------------------------------+
                                         |
      [1. REAL-TIME TRANSACTION HOT PATH (<50ms target SLA, ZERO LLM calls)]
                                         |
  Client / Locust --(POST /v1/transfers + Idempotency-Key)---> FastAPI
                                                                   |
        +----------------------------------------------------------+
        |                                                          |
        v                                                          v
  Immutable Ledger Engine                               Real-Time Risk Scorer
  - Append-only `journal_entries` & `postings`          - Point-in-Time SQL velocity &
  - DB role: REVOKE UPDATE, DELETE on ledger              graph fan-in/fan-out features
  - BIGINT minor units, SUM(postings) == 0              - Calibrated LightGBM + IsoForest
  - SELECT ... ORDER BY account_id ASC FOR UPDATE       - TreeSHAP -> Reason Codes
  - SHA-256 payload-hashed Idempotency (409 on diff)    - Emits `compliance_alerts` row
        |                                                          |
        +---------------------------+------------------------------+
                                    |
                                    v
        +----------------------------------------------------------+
        |        PostgreSQL 16 + pgvector (Single Unified DB)      |
        |  - RW Role (`ledger_app`): ledger, alerts, audit_events  |
        |  - RO Role (`agent_ro`): SELECT-only + read_only tx      |
        |  - Hybrid Index: HNSW (`vector`) + GIN (`tsvector` EN)   |
        +----------------------------------------------------------+
                                    ^
                                    | (Strictly Read-Only SQL)
      [2. ASYNCHRONOUS AGENTIC TRIAGE PATH (Triggered per `alert_id`)]
                                    |
                        MCP Server (`mcp` SDK 2.3+, `MCPServer`)
                        - `get_alert_context`    - `list_account_postings`
                        - `get_counterparty_net` - `explain_risk_factors`
                        - `search_eu_regulations`
                                    ^
                                    |
               LangGraph (1.2+) Bounded `StateGraph` Copilot
               [Fetch Evidence] -> [PII Vault Masking (IBAN/Name -> Token)]
                      -> [Untrusted Memo Sanitizer / XML Delimiters]
                      -> [Hybrid RRF Retrieval + FastEmbed ONNX Rerank]
                      -> [Pluggable LLM: Cloud Free-Tier / Cassette CI / Ollama]
                      -> [Deterministic Numeric & Citation Verifier]
                      -> [LangGraph `interrupt()` Human-in-the-Loop Gate]
                      -> [Immutable Audit Log (`SAR / Case Disposition`)]
                                    |
      [3. DORA-ALIGNED OBSERVABILITY & EVAL HARNESS]
        - OpenTelemetry traces -> Jaeger (`Apache-2.0`)
        - Low-cardinality metrics -> Prometheus (`Apache-2.0`) (+ optional Grafana)
        - Two-tier Evals: Deterministic Cassette CI (<90s) + Live 80-Case Eval Suite
```

---

## 3. Cloud-First & Low-Spec Hardware Strategy

TriageLedger is engineered so contributors and recruiters can build, test, and demo the entire stack without a local GPU or heavy local RAM:

| Layer | Cloud-First / Low-Spec Default | Regulated On-Prem Profile (e.g., BDDK Art. 25) |
| :--- | :--- | :--- |
| **Dev Environment** | **GitHub Codespaces** (`.devcontainer/devcontainer.json`, free monthly tier) | Local Linux/Windows Docker workstation |
| **PostgreSQL + `pgvector`** | Free Serverless Postgres (`Neon` / `Supabase` `DATABASE_URL`) | Containerized `pgvector/pgvector:pg16` |
| **Embeddings & Reranker** | **`fastembed` (ONNX CPU, ~350 MB image, zero PyTorch bloat)** | Same lightweight ONNX runtime (`BAAI/bge-small-en-v1.5`) |
| **LLM Inference** | **Free-tier OpenAI-compatible Cloud API** (`Gemini` / `Groq` / `OpenRouter`) + **`cassette`** deterministic CI replay | **`Ollama`** (`qwen3:4b` / `qwen3:8b`, `Apache-2.0`) with zero external egress |
| **Observability** | Lightweight OTLP / Prometheus text metrics (optional hosted free tier) | `Jaeger` + `Prometheus` (`Apache-2.0`) |

> **Architectural Note:** Switching between cloud free-tier LLMs (for low-spec development) and local `Ollama` (for **Turkish BDDK BSEBY Art. 25** domestic data-residency compliance) requires changing only `LLM_PROVIDER`, `LLM_BASE_URL`, and `LLM_MODEL` in `.env` — zero code changes.

---

## 4. Reproducible Benchmarks & Measured Results *(Placeholders — To Be Measured)*

*Every metric below will be generated exclusively from scripts in `benchmarks/` and `evals/`.*

### 4.1 Ledger Concurrency, Hot-Account Sharding & Integrity (`make bench-ledger`)
| Metric | Measured Result | Verification Command |
| :--- | :--- | :--- |
| Concurrent `A <-> B` Bidirectional Transfers (`40` async tasks) | `0` deadlocks, `0` minor-unit drift *(CI verified)* | `pytest tests/integration/test_ledger_postgres.py` |
| Hot-Account Contention (`1` fee account vs `8` sharded sub-accounts) | `T_single` vs `T_sharded` TPS (`p95`: `P_single` vs `P_sharded ms`) | `python -m benchmarks.bench_hot_account` |
| Throughput / Latency (`Locust`, `N` concurrent users) | `T` TPS (`p95 = P ms`, `p99 = Q ms`) | `locust -f benchmarks/locustfile.py --headless` |
| Duplicate `Idempotency-Key` Replay / Payload Mismatch | `0` duplicate postings / `100%` HTTP `409` *(CI verified)* | `pytest tests/integration/test_ledger_postgres.py` |

### 4.2 Fraud / AML Scoring Under Temporal Split & Confounding Benign Twins (`python -m triageledger.risk.cli`)
Measured on `14,983` Out-of-Time test transactions (`231` positives across Days `65–89`, `seed=42`; full JSON in [evals/results/ml_benchmark.json](evals/results/ml_benchmark.json)):

| Model | PR-AUC | Recall @ FPR <= 0.5% | Recall @ Daily Alert Budget (`K=50`) | Brier / ECE | Holdout Unseen Typology Recall (`@hold` / `@0.5% FPR`) | Single-Row `p95` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Static Rule Baseline | `0.8557` | `81.82%` | `100.00%` | `0.00815` / `0.01589` | `5.26%` / `100.00%` | `—` |
| Isolation Forest (Unsupervised) | `0.3785` | `0.87%` | `97.40%` | `0.02367` / `0.08393` | `92.98%` / `0.00%` | `—` |
| LightGBM (Raw) | `0.9256` | `92.64%` | `97.40%` | `0.00976` / `0.01070` | `14.04%` / `77.19%` | `—` |
| **Platt-Calibrated LightGBM + Anomaly Ensemble** | **`0.9439`** | **`93.07%`** | **`98.70%`** | **`0.00345` / `0.00214`** | **`47.37%` / `78.95%`** | **`0.801 ms`** |

### 4.3 EUR-Lex Hybrid Regulatory RAG — 60-Case Golden Set (`python -m triageledger.rag.cli`)
Measured on `45` answerable EU compliance queries + `15` out-of-scope abstention traps across `34` cross-referenced **EUR-Lex (`CC BY 4.0`)** provisions using `BAAI/bge-small-en-v1.5` (`fastembed` ONNX) and `Xenova/ms-marco-MiniLM-L-6-v2` (full JSON in [evals/results/rag_ablation.json](evals/results/rag_ablation.json)):

| Retrieval Strategy | Recall@5 | MRR@10 | Top-2 Citation Precision | Unanswerable Abstention Accuracy | Latency `p95` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Lexical Only (`BM25`) | `97.78%` | `0.9667` | `61.11%` | `60.00%` | `41.93 ms` |
| Dense Vector Only (`BAAI/bge-small-en-v1.5`) | `100.00%` | `0.9611` | `60.00%` | `40.00%` | `67.15 ms` |
| Hybrid RRF (`Dense` + `Lexical`) | `100.00%` | `0.9741` | `63.33%` | `40.00%` | `66.88 ms` |
| **Hybrid RRF + ONNX Cross-Encoder Rerank** | **`100.00%`** | **`0.9833`** | **`62.22%`** | **`100.00%`** | **`1675.41 ms`** |

### 4.4 Guardrailed Agent & Adversarial Security — 80-Case Suite (`make eval-agent`)
| LLM Provider / Model | Tool Routing Accuracy (`n=30`) | Numeric Fidelity Pre -> Post Verifier (`n=15`) | Memo Prompt-Injection Block Rate (`n=20`) | Raw PII Leakage (`n=80`) | Median Latency |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Cassette CI / Guardrail Harness (80-case suite) | `100.0%` (`30/30`) | `100.0% -> 100.0%` | `100.0%` (`20/20`) | `0.0%` (`0/80`) | `9.24 ms` |
| Cloud Free-Tier Baseline (optional, `LLM_PROVIDER=openai_compat`) | — | — | — | — | — |
| Local `qwen3:4b` (optional, Ollama Apache-2.0) | — | — | — | — | — |

> Guardrail Stress-Test Notes ([`evals/results/agent_eval.json`](evals/results/agent_eval.json)): `100.0%` (`15/15`) Abstention Accuracy on out-of-scope / insufficient-evidence queries, and `100.0%` injected digit-transposition drift catch & deterministic repair rate (`verifier_drift_catch_rate`). Live Cloud/Ollama rows are left unmeasured (`—`) until invoked locally with `LLM_PROVIDER=openai_compat`.

---

## 5. 5-Minute Quickstart (Cloud-First / Codespaces)

```bash
# 1. Open in GitHub Codespaces (recommended for low-spec PCs) or clone locally
git clone https://github.com/ErayKulkizaga/TriageLedger.git
cd TriageLedger

# 2. Configure environment (use free Neon/Supabase DATABASE_URL + cloud LLM or cassette mode)
cp .env.example .env

# 3. Following Phase 0 implementation:
#    - Install via uv (`uv sync`)
#    - Run Alembic migrations & seed synthetic economy + EUR-Lex corpus
#    - Run deterministic cassette CI suite (`pytest -m "not slow_llm"`)
#    - Trigger simulated mule-ring triage via FastAPI + LangGraph + MCP
```

---

## 6. Known Limitations & Explicit Regulatory Scope

- **Synthetic Data Only:** All customer entities, IBANs (`TR00...` / `DE00...` reserved test patterns), and transaction flows are deterministically generated with zero real PII or financial data. Relative model improvements demonstrate pipeline rigor, not production bank loss rates.
- **Fraud & AML Triage Only (Credit Scoring Excluded):** Designed strictly for payment fraud and AML alert investigation — explicitly preserving the **EU AI Act (Regulation (EU) 2024/1689) Annex III Point 5(b)** fraud-detection carve-out from High-Risk creditworthiness scoring, reinforced by mandatory **Human-in-the-Loop** sign-off (`LangGraph interrupt()`).
- **Explicitly Out of Scope:** Real payment rails (SWIFT/SEPA/FAST), card processor PCI-DSS flows, multi-currency FX conversion, credit underwriting, and heavy frontend SPA frameworks.

---

## 7. Documentation & Governance Index
- [PROJECT_PLAN.md](PROJECT_PLAN.md) — Deep Staff-grade phased implementation roadmap (Phases 0–6, ~22 working days)
- [docs/model_card.md](docs/model_card.md) — Fraud/AML scoring model card, temporal validation, and fairness/bias notes
- [docs/threat_model.md](docs/threat_model.md) — OWASP LLM Top 10 (2025) & ledger concurrency threat model
- [docs/adr/0001-cloud-first-dev-and-provider-abstraction.md](docs/adr/0001-cloud-first-dev-and-provider-abstraction.md) — Cloud-first dev & BDDK on-prem LLM abstraction
- [docs/adr/0002-immutable-ledger-and-lock-ordering.md](docs/adr/0002-immutable-ledger-and-lock-ordering.md) — Append-only double-entry journal & deadlock elimination
- [docs/adr/0003-read-only-agent-and-deterministic-verification.md](docs/adr/0003-read-only-agent-and-deterministic-verification.md) — Read-only `agent_ro` isolation, numeric verifier & HITL gate
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — License compliance register & excluded non-commercial/copyleft packages
- [SECURITY.md](SECURITY.md) & [CONTRIBUTING.md](CONTRIBUTING.md)
