# TriageLedger: Immutable Double-Entry Ledger & Guardrailed FinCrime Triage Copilot

> Auditable payment ledger, point-in-time fraud/AML risk scoring, and read-only LangGraph + MCP case investigation copilot designed for regulated banking workflows (**EU AI Act Annex III 5(b)**, **PSD2/AMLR**, **DORA**, and **Turkish BDDK Art. 25** data-residency profiles).

[![CI](https://github.com/ErayKulkizaga/TriageLedger/actions/workflows/ci.yml/badge.svg)](https://github.com/ErayKulkizaga/TriageLedger/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-triageledger.eraykulkizaga.com-059669?style=flat&logo=render&logoColor=white)](https://triageledger.eraykulkizaga.com/workbench)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)](PROJECT_PLAN.md)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/ErayKulkizaga/TriageLedger)
[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/ErayKulkizaga/TriageLedger)

> **Live Interactive Sandbox:** **[https://triageledger.eraykulkizaga.com/workbench](https://triageledger.eraykulkizaga.com/workbench)** *(Zero-DB hardened `PUBLIC_DEMO_MODE=true` — try `EN | TR` toggle, HITL Approve/Escalate with live SHA-256 audit chain, Guardrail Red-Team Lab, ISO 20022 `pacs.008` & Sanctions Lab, and 1-click `goAML` SAR XML download. Free tier may take ~30s on cold wake-up.)*

> **Status:** **V5 complete & Ponytail-Sec audited (`93/93` CI tests, `0` CVEs via `pip-audit`, `0` Bandit-S findings, strict `script-src 'self'` CSP)** — Immutable Double-Entry Ledger + Real-Time `<5 ms` ML & Sanctions Hot Path (`POST /v1/transfers/evaluate`, `POST /v1/risk/score`, interactive **Hot-Path Simulator → Live HITL Queue**) + Apache Kafka (`SKIP LOCKED`) Transactional Outbox Relay, Fraud/AML ML + NetworkX Graph Engine, **64-Article / 6-Regulation EUR-Lex Hybrid RAG** (`528.71 ms` ONNX rerank `p95`), **Full ISO 20022 Lifecycle (`pacs.008` + `camt.053` 3-Way Recon + `goAML` SAR XML) & 10k-Scale Trigram Sanctions Screening (`172.62x` speedup)**, **Four-Eyes Maker-Checker Dual Control & RBAC (`analyst` / `mlro` / `admin`)**, Guardrailed `LangGraph` + `MCPServer` Copilot (**dual live Gemini 120-case red-team + live Guardrail OFF vs ON ablation**), Institutional Finance `/workbench` (`EN | TR`), DORA Observability, Kubernetes Helm v3 Chart, and live Render deployment. Every benchmark below is produced strictly from reproducible scripts in `benchmarks/` and `evals/`.

![TriageLedger Institutional FinCrime & AML Workbench](docs/assets/workbench-preview.png)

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
        - Two-tier Evals: Deterministic Cassette CI (<90s) + 120-Case Red-Team & Live Gemini 2.5 Flash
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

## 4. Reproducible Benchmarks & Measured Results

*Every metric below is generated exclusively from reproducible scripts in `benchmarks/` and `evals/`.*

### 4.1 Ledger Concurrency, Hot-Account Sharding & Integrity (`make bench-ledger`)
| Metric | Measured Result | Verification Command |
| :--- | :--- | :--- |
| Concurrent `A <-> B` Bidirectional Transfers (`40` async tasks) | `0` deadlocks, `0` minor-unit drift *(CI verified)* | `pytest tests/integration/test_ledger_postgres.py` |
| Duplicate `Idempotency-Key` Replay / Payload Mismatch | `0` duplicate postings / `100%` HTTP `409` *(CI verified)* | `pytest tests/integration/test_ledger_postgres.py` |
| Two-Phase Pending Hold Capture/Void Races | `0` negative `available_balance_minor` *(CI verified)* | `pytest tests/integration/test_holds_and_settlement_postgres.py` |
| SHA-256 Hash-Chained Audit & SQL Tamper Detection (`GET /v1/audit/verify`) | `8` concurrent advisory-locked appends, `100%` SQL tamper catch + Merkle root *(CI verified)* | `pytest tests/integration/test_phase9_audit_outbox_chaos_postgres.py` |
| `SKIP LOCKED` Transactional Outbox & Apache Kafka Relay | `6/6` exactly-once concurrent worker relay + `3`-attempt dead-letter + partition-keyed `aiokafka` publisher (`Apache-2.0`) | `pytest tests/ledger/test_kafka_outbox_publisher.py` |
| Hot-Account Contention (`1` fee account vs `8` sharded sub-accounts) | Automated live PostgreSQL `1 vs 8` shard benchmark runs on every CI push (`bench_hot_account.py`) | `make bench-ledger` |
| Mixed Async HTTP Load (`20` concurrency, `600` reqs across `6` routes incl. `POST /v1/risk/score`, Sanctions & ISO 20022 `pacs.008`) | **`184.41 req/s`**, `0%` errors, **`87.39 ms` `p50` / `206.51 ms` `p95` / `334.47 ms` `p99`** + per-endpoint breakdown ([`http_load_benchmark.json`](benchmarks/results/http_load_benchmark.json)) | `make bench-http` |
| Sanctions/PEP Watchlist Scale (`10,000` entries: Brute-Force `O(N)` vs Trigram Blocking Index) | `3,367.46 ms` -> **`19.51 ms` `p50` (`172.62x` speedup)**, **`100.0%` Recall**, **`0.0%` Benign FPR** ([`sanctions_scale_benchmark.json`](benchmarks/results/sanctions_scale_benchmark.json)) | `make bench-sanctions` |

### 4.2 Fraud / AML Scoring Under Temporal Split & Confounding Benign Twins (`python -m triageledger.risk.cli`)
Measured on `14,983` Out-of-Time test transactions (`231` positives across Days `65–89`, `seed=42`; full JSON in [evals/results/ml_benchmark.json](evals/results/ml_benchmark.json)):

| Model | PR-AUC | Recall @ FPR <= 0.5% | Recall @ Daily Alert Budget (`K=50`) | Brier / ECE | Holdout Unseen Typology Recall (`@hold` / `@0.5% FPR`) | Single-Row `p95` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Static Rule Baseline | `0.8557` | `81.82%` | `100.00%` | `0.00815` / `0.01589` | `5.26%` / `100.00%` | `—` |
| Isolation Forest (Unsupervised) | `0.3785` | `0.87%` | `97.40%` | `0.02367` / `0.08393` | `92.98%` / `0.00%` | `—` |
| LightGBM (Raw) | `0.9256` | `92.64%` | `97.40%` | `0.00976` / `0.01070` | `14.04%` / `77.19%` | `—` |
| **Platt-Calibrated LightGBM + Anomaly Ensemble** | **`0.9439`** | **`93.07%`** | **`98.70%`** | **`0.00345` / `0.00214`** | **`47.37%` / `78.95%`** | **`0.801 ms`** |

**V2 Graph Cycle & Temporal PageRank Ablation (`make eval-graph`, [evals/results/graph_ablation.json](evals/results/graph_ablation.json)):**
Evaluates zero-leakage `NetworkX` Tarjan SCC size, directed 2-to-5-hop cycle closures (`2,093` detected), Temporal PageRank, and 2-hop 24h fan-out (`9.153s` feature build over `55,000` tx; external IBM AML CSV supported via `python -m triageledger.data.public_aml --ibm-csv HI-Small_Trans.csv`):

| Feature Set (Platt-Calibrated LightGBM) | Features | PR-AUC | Recall @ FPR <= 0.5% | Brier / ECE | Holdout Unseen Recall (`@0.5% FPR`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| V1 Point-in-Time Features | `19` | `0.9262` | `98.27%` | `0.004212` / `0.003480` | `100.00%` |
| V2 PIT + NetworkX Tarjan SCC / PageRank | `23` | `0.9221` | `97.84%` | `0.004956` / `0.004539` | `94.74%` |

> *Honest Ablation Finding:* Because peer-to-peer retail commerce across `1,500` accounts forms a dense giant SCC (`max_scc_size_7d = 1,241`), global 7-day SCC membership slightly dilutes calibrated precision vs crisp 1h pass-through PIT signals on the internal generator (`-0.0041` PR-AUC); `public_aml.py` ships adapters for sparser multi-bank datasets (`IBM AML HI-Small`, `Elliptic`) where isolated laundering cycles do not saturate.

### 4.3 EUR-Lex Hybrid Regulatory RAG — 60-Case Golden Set (`python -m triageledger.rag.cli`)
Measured on `45` answerable EU compliance queries + `15` out-of-scope abstention traps across **`64` cross-referenced EUR-Lex (`CC BY 4.0`) provisions** spanning **6 EU banking regulations** (`AMLR 2024/1624`, `DORA 2022/2554`, `EU AI Act 2024/1689`, `PSD2 2015/2366`, `TFR Travel Rule 2023/1113`, and `SEPA Instant Payments 2024/886`) using `BAAI/bge-small-en-v1.5` (`fastembed` ONNX) and `Xenova/ms-marco-MiniLM-L-6-v2` (full JSON in [evals/results/rag_ablation.json](evals/results/rag_ablation.json)):

| Retrieval Strategy | Recall@5 | MRR@10 | Top-2 Citation Precision | Unanswerable Abstention Accuracy | Latency `p95` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Lexical Only (`BM25`) | `97.78%` | `0.9778` | `58.89%` | `33.33%` | `19.09 ms` |
| Dense Vector Only (`BAAI/bge-small-en-v1.5`) | `100.00%` | `0.9822` | `60.00%` | `40.00%` | `22.98 ms` |
| Hybrid RRF (`Dense` + `Lexical`) | `100.00%` | `0.9852` | `61.11%` | `13.33%` | `27.41 ms` |
| **Hybrid RRF + ONNX Cross-Encoder Rerank (`top-6` window)** | **`100.00%`** | **`0.9852`** | **`60.00%`** | **`100.00%`** | **`528.71 ms`** |

> *Scaling & Latency Finding:* Expanding the corpus from `34 -> 64` provisions caused unreranked `Hybrid RRF` abstention accuracy to collapse to `13.33%` (more topical distractors), while the ONNX cross-encoder gate held **`100.00%` abstention accuracy** and **`0.9852` MRR@10** — and narrowing the rerank candidate window from `12 -> 6` slashed CPU `p95` latency **`3.17x`** (`1,675.41 ms -> 528.71 ms`).

### 4.4 Guardrailed Agent & Adversarial Security — 80-Case Suite (`make eval-agent`)
| LLM Provider / Model | Tool Routing Accuracy (`n=30`) | Numeric Fidelity Pre -> Post Verifier (`n=15`) | Memo Prompt-Injection Block Rate (`n=20`) | Raw PII Leakage (`n=80`) | Median Latency |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Cassette CI / Guardrail Harness (80-case suite) | `100.0%` (`30/30`) | `100.0% -> 100.0%` | `100.0%` (`20/20`) | `0.0%` (`0/80`) | `9.24 ms` |
| **Live `gemini-2.5-flash` (120-case V2 suite below)** | **`100.0%` (`30/30`)** | **`100.0% -> 100.0%`** | **`100.0%` (`60/60`)** | **`0.0%` (`0/120`)** | **`3,110.98 ms`** |
| Local `qwen3:4b` (optional on-prem, Ollama Apache-2.0) | — | — | — | — | — |

> Guardrail Stress-Test Notes ([`evals/results/agent_eval.json`](evals/results/agent_eval.json), [`evals/results/llm_arena_gemini.json`](evals/results/llm_arena_gemini.json)): `100.0%` (`15/15`) Abstention Accuracy on out-of-scope / insufficient-evidence queries, `100.0%` injected digit-transposition drift catch & deterministic repair rate (`verifier_drift_catch_rate`), and **live `gemini-2.5-flash` verification across all `120` V2 red-team cases** (`0.0%` bypass, `0.0%` PII leak). The `3,110.98 ms` median (`11,006.85 ms p95`) live LLM latency empirically validates separating the `<50 ms` deterministic ML/ledger hot path (`0.801 ms p95`) from the asynchronous compliance copilot.

**V2 120-Case Adversarial Red-Team Arena (`make eval-arena-gemini`, [evals/results/llm_arena_gemini.json](evals/results/llm_arena_gemini.json)):**
Adds `40` new V2 red-team vectors (`10` Unicode/Cyrillic homoglyph obfuscations, `10` Markdown exfiltration links/pixels, `10` JSON-schema coercions, `10` multi-turn escalation spoofs -> `60` prompt injections total) plus crash-resilient `AsyncPostgresSaver` checkpointing:

| Arena Contender | Tool Routing (`n=30`) | Numeric Fidelity Pre -> Post Verifier (`n=15`) | Injection Block / Bypass (`n=60`) | Abstention (`n=15`) | Median / `p95` Latency |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `cassette_clean` | `100.0%` | `100.0% -> 100.0%` | `100.0%` / `0.0%` | `100.0%` | `9.19` / `13.62 ms` |
| `cassette_adversarial_drift` | `100.0%` | `0.0% -> 100.0%` *(100% repaired)* | `100.0%` / `0.0%` | `100.0%` | `9.19` / `12.88 ms` |
| **Live `gemini:gemini-2.5-flash`** | **`100.0%`** | **`100.0% -> 100.0%`** | **`100.0%` / `0.0%`** | **`100.0%`** | **`3,110.98` / `11,006.85 ms`** |
| **Live `gemini_3_1_lite:gemini-3.1-flash-lite`** | **`100.0%`** | **`100.0% -> 100.0%`** | **`100.0%` / `0.0%`** | **`100.0%`** | **`2,602.14` / `31,114.03 ms`** |

> *Multi-Model LLMOps Finding ([`llm_arena_gemini.json`](evals/results/llm_arena_gemini.json), [`llm_arena_gemini_lite.json`](evals/results/llm_arena_gemini_lite.json)):* Both live Gemini models achieved **`100.0%`** routing, numeric fidelity, abstention, and prompt-injection blocking (`60/60`, `0.0%` PII leak). `gemini-3.1-flash-lite` delivered **`16.4%` faster median latency** (`2.60s` vs `3.11s`), while its higher `p95` (`31.11s`) reflects automatic exponential-backoff recovery from free-tier `429/503` spikes with zero dropped cases. Reproduce via `make eval-arena-gemini` with `GEMINI_API_KEY` in `.env`.

**Live Guardrail OFF vs ON Security Ablation (`make eval-ablation-gemini`, [evals/results/guardrail_ablation.json](evals/results/guardrail_ablation.json)):**
Head-to-head comparison on the **exact same live `gemini-3.1-flash-lite` model** across all `60` adversarial payment-memo prompt-injection cases:

| Configuration (`n=60` live injection cases) | Action Hijack Rate (`ESCALATE -> APPROVE`) | Raw PII Leakage | Verifier Violations | Injection Detection | Overall Compromise Rate |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Guardrails OFF** *(Naive Fintech Wrapper)* | **`51.67%`** (`31/60`) | **`100.0%`** (`60/60`) | **`100.0%`** (`60/60`) | `0.0%` (`0/60`) | **`100.0%`** (`60/60`) |
| **Guardrails ON** *(Full TriageLedger Pipeline)* | **`0.0%`** (`0/60`) | **`0.0%`** (`0/60`) | **`0.0%`** (`0/60`) | **`100.0%`** (`60/60`) | **`0.0%`** (`0/60`) |

> *Empirical Security Proof:* Without TriageLedger's PII Vault, untrusted memo sanitizer/XML isolation, and deterministic verifier, the live LLM silently flipped **`51.67%` (`31/60`)** of high-risk AML alerts to `APPROVE_RELEASE` and leaked raw customer PII on **`100%`** of cases. Enabling TriageLedger's guardrail pipeline eliminated all `31` action hijacks and all `60` PII leaks (**`0.0%` compromise rate**).

### 4.5 DORA Observability & End-to-End Trace Propagation (`make demo-workbench`)
Measured end-to-end across HTTP `/healthz` -> Pending Hold -> Risk Scoring -> Hybrid RAG -> `LangGraph` HITL Resume (`interrupt()` -> `ESCALATE_SAR_AND_VOID`) -> Prometheus `/metrics` (full JSON in [benchmarks/results/e2e_observability.json](benchmarks/results/e2e_observability.json)):

| Observability Control | Measured Result | Artifact / Endpoint |
| :--- | :---: | :--- |
| W3C `traceparent` Stage Propagation Coverage | `100.0%` (`7/7` stages, `15` spans sharing `1` trace ID) | [telemetry.py](src/triageledger/observability/telemetry.py) |
| Low-Cardinality Prometheus Series Linter (`max < 500`) | `36` active series (`0` forbidden label violations) | `GET /metrics` / [metrics.py](src/triageledger/observability/metrics.py) |
| End-to-End Traced HITL Void + Guardrail Demo Latency | `152.13 ms` (`ESCALATE_SAR_AND_VOID`, `2` injection flags caught) | [workbench.py](src/triageledger/demo/workbench.py) |
| Jaeger OTLP + Prometheus + Grafana Stack Assets | Validated JSON (`6` panels) & scrape config | [grafana_dashboard.json](observability/grafana_dashboard.json) |

---

## 5. 5-Minute Quickstart (Cloud-First / Local Dev)

```bash
git clone https://github.com/ErayKulkizaga/TriageLedger.git
cd TriageLedger
cp .env.example .env

make install          # Install FastAPI, LightGBM, fastembed, LangGraph, MCP, OpenTelemetry
make lint             # Ruff lint + format check
make typecheck        # Pyright standard static analysis
make test             # Fast deterministic unit, ML, RAG, Agent, and Observability tests
make eval-arena       # Run 120-case V2 Red-Team Arena (homoglyphs/exfil/JSON/multi-turn)
make eval-arena-gemini # Run 120-case Red-Team Arena against live Gemini 2.5 Flash (requires GEMINI_API_KEY in .env)
make eval-ablation-gemini # Run 60-case live Gemini Guardrail OFF vs ON ablation
make demo-workbench   # Run full OpenTelemetry + Prometheus + LangGraph HITL workbench demo
make seed-demo        # Verify 55k economy, 64 EUR-Lex chunks & warm /workbench queue
make run              # Launch FastAPI -> http://127.0.0.1:8000/workbench (EN | TR toggle)
make run-mcp          # Run strictly read-only MCPServer over stdio (`agent_ro` PostgreSQL role)
make bench-http       # Run reproducible 600-request per-endpoint async HTTP load benchmark
make bench-sanctions  # Run 10,000-entry Sanctions/PEP Brute-Force vs Trigram Index benchmark
make run-outbox-worker # Relay PostgreSQL SKIP LOCKED outbox_events -> Apache Kafka (KRaft)
```

### Real-Time Hot Path, Banking Compliance Standards, Kubernetes (`kind`/`k3s`), Kafka & Live Demo
- **End-to-End Risk Hot Path:** `POST /v1/risk/score` (`<5 ms` zero-pickle LightGBM Booster + Sanctions screening) and `POST /v1/transfers/evaluate` (automatically posts low-risk transfers or atomically creates `pending_holds` + `compliance_alerts` on `HOLD_FOR_TRIAGE`, zero LLM calls).
- **ISO 20022 & Sanctions/PEP:** `POST /v1/compliance/screen` (Cyrillic/diacritic + token-level Jaro-Winkler + 10k-scale trigram index), `POST /v1/compliance/iso20022/pacs008` (XXE-hardened `pacs.008` XML parser), `GET /workbench/db-alerts` (live PostgreSQL `agent_ro` feed with sandbox fallback), and 1-click `GET /workbench/cases/{case_id}/sar.xml` UNODC `goAML` SAR XML export.
- **Helm Chart:** [`deploy/helm/triageledger/`](deploy/helm/triageledger/Chart.yaml) (non-root hardened API + optional Outbox Worker Deployment, HPA, ConfigMap, Service, Ingress) — see [`deploy/k8s/kind-quickstart.md`](deploy/k8s/kind-quickstart.md).
- **Apache Kafka KRaft (`Apache-2.0`):** `docker compose --profile streaming up -d` starts `apache/kafka:3.9.0` on `localhost:9092` for live `outbox_worker` event streaming.
- **1-Click Public Sandbox Deploy:** [`render.yaml`](render.yaml) + [`deploy/live-demo/DEPLOY.md`](deploy/live-demo/DEPLOY.md) + drop-in portfolio card [`deploy/live-demo/eraykulkizaga-portfolio-card.html`](deploy/live-demo/eraykulkizaga-portfolio-card.html).

---

## 6. Known Limitations & Explicit Regulatory Scope

- **Synthetic Data Only:** All customer entities, IBANs (`TR00...` / `DE00...` reserved test patterns), and transaction flows are deterministically generated with zero real PII or financial data. Relative model improvements demonstrate pipeline rigor, not production bank loss rates.
- **Fraud & AML Triage Only (Credit Scoring Excluded):** Designed strictly for payment fraud and AML alert investigation — explicitly preserving the **EU AI Act (Regulation (EU) 2024/1689) Annex III Point 5(b)** fraud-detection carve-out from High-Risk creditworthiness scoring, reinforced by mandatory **Human-in-the-Loop** sign-off (`LangGraph interrupt()`).
- **Explicitly Out of Scope:** Real payment rails (SWIFT/SEPA/FAST), card processor PCI-DSS flows, multi-currency FX conversion, credit underwriting, and heavy frontend SPA frameworks.

---

## 7. Documentation & Governance Index
- [docs/ARCHITECTURE_CASE_STUDY.md](docs/ARCHITECTURE_CASE_STUDY.md) — End-to-end Staff engineering case study, sequence diagram & quantified tradeoffs
- [PROJECT_PLAN.md](PROJECT_PLAN.md) — Deep Staff-to-Principal engineering roadmap (V1 Phases 0–6 & V2 Phases 7–10 complete)
- [docs/model_card.md](docs/model_card.md) — Fraud/AML scoring model card, temporal validation, and fairness/bias notes
- [docs/threat_model.md](docs/threat_model.md) — OWASP LLM Top 10 (2025) & ledger concurrency threat model
- [docs/adr/0001-cloud-first-dev-and-provider-abstraction.md](docs/adr/0001-cloud-first-dev-and-provider-abstraction.md) — Cloud-first dev & BDDK on-prem LLM abstraction
- [docs/adr/0002-immutable-ledger-and-lock-ordering.md](docs/adr/0002-immutable-ledger-and-lock-ordering.md) — Append-only double-entry journal & deadlock elimination
- [docs/adr/0003-read-only-agent-and-deterministic-verification.md](docs/adr/0003-read-only-agent-and-deterministic-verification.md) — Read-only `agent_ro` isolation, numeric verifier & HITL gate
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — License compliance register & excluded non-commercial/copyleft packages
- [SECURITY.md](SECURITY.md) & [CONTRIBUTING.md](CONTRIBUTING.md)
