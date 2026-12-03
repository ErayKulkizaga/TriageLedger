# Third-Party Notices & License Compliance Register

**TriageLedger** source code is licensed under the **MIT License** ([LICENSE](LICENSE)). All runtime dependencies, models, synthetic data generators, and regulatory corpus sources have been audited for **commercial portfolio use** with zero non-commercial (`CC BY-NC`), strong-copyleft (`GPL-3.0`), or proprietary CLI runtime contamination.

---

## 1. Core Software & Tooling Dependencies
| Component | License | Usage & Notes |
| :--- | :--- | :--- |
| Python `3.12+` / `FastAPI` / `Pydantic` / `SQLAlchemy` / `Alembic` | PSF / MIT / MIT / MIT / MIT | Permissive core API and ORM stack |
| `PostgreSQL 16` + `pgvector` | PostgreSQL License | Unified relational, vector (`HNSW`), and lexical (`tsvector`) store |
| `NumPy` / `scikit-learn` / `LightGBM` / `SHAP` | BSD-3-Clause / BSD-3-Clause / MIT / MIT | Tabular risk modeling, calibration, and `TreeSHAP` explanations |
| `Faker` | MIT | Synthetic entity & profile generation (zero real PII) |
| `fastembed` (`onnxruntime`) | Apache-2.0 (`MIT` for onnxruntime) | Lightweight CPU-friendly embeddings & reranking without PyTorch bloat |
| `LangGraph` / `mcp` Python SDK | MIT / MIT | Stateful agent workflow and stateless `MCPServer` protocol |
| `OpenTelemetry` Python SDK / `Prometheus` / `Jaeger` | Apache-2.0 / Apache-2.0 / Apache-2.0 | Distributed tracing and low-cardinality metrics |
| `aiokafka` / `Apache Kafka 3.9 (KRaft)` | Apache-2.0 / Apache-2.0 | Partition-keyed transactional outbox event relay (Redpanda excluded due to BSL-1.1) |
| `Inter` & `IBM Plex Mono` (self-hosted WOFF2) | SIL OFL 1.1 | Institutional workbench typography bundled locally (`font-src 'self'`, zero external CDN) |
| `Locust` | MIT | Python concurrency and load testing |

### Optional Monitoring Sidecar Boundary (`Grafana OSS`)
- `Grafana OSS` is licensed under **AGPLv3**. TriageLedger does **not** embed, link, or modify Grafana source code; when enabled via an optional monitoring profile, an unmodified `grafana/grafana-oss` container queries Prometheus externally over HTTP. Core observability works 100% permissively via Apache-2.0 `Jaeger` and `Prometheus` UIs alone.

---

## 2. Permissive Local Models & Embeddings (Optional On-Prem Profile)
| Artifact | License | Source / Notes |
| :--- | :--- | :--- |
| `Ollama` Runtime | MIT | Optional local/on-prem runtime (`BDDK Art. 25` profile) |
| `Qwen/Qwen3-4B` & `Qwen/Qwen3-8B` | Apache-2.0 | Permissive commercial open-weight models (`Qwen2.5-3B` excluded due to Non-Commercial license) |
| `microsoft/Phi-4-mini-instruct` | MIT | Permissive fallback open-weight model |
| `BAAI/bge-small-en-v1.5` | MIT | Lightweight (`~133 MB`) English dense embedding model |
| `Xenova/ms-marco-MiniLM-L-6-v2` | Apache-2.0 | ONNX cross-encoder reranker |

---

## 3. Regulatory Corpus Attributions

### European Union Legislation (`EUR-Lex` — `CC BY 4.0`)
Regulatory texts ingested for retrieval-augmented compliance grounding—specifically **Regulation (EU) 2024/1689 (EU AI Act)**, **Directive (EU) 2015/2366 (PSD2)**, **Regulation (EU) 2024/1624 (AMLR)**, and **Regulation (EU) 2022/2554 (DORA)**—are reused in accordance with **Commission Decision 2011/833/EU** and the **EUR-Lex Legal Notice** under **Creative Commons Attribution 4.0 International (`CC BY 4.0`)**:
- **Attribution:** `© European Union, https://eur-lex.europa.eu, 1998–2026`
- **Notice of Adaptation:** Original Official Journal texts are segmented into hierarchical article/paragraph Markdown/JSON chunks with cross-reference metadata for RAG indexing, without altering the legal meaning of the provisions. EU emblems and logos are excluded.

### Turkish Official Statutory References (`Law No. 5846 FSEK Article 31`)
Architectural notes referencing **Law No. 5549 (MASAK)**, **Law No. 6493 (Payment Institutions)**, **Law No. 5411 (Banking Law)**, **Law No. 6698 (KVKK)**, and **BDDK BSEBY Regulation** rely solely on official promulgated legislation, which is free for reproduction, processing, and dissemination under **Article 31 of Turkish Law No. 5846 (FSEK)**. Informal non-statutory agency brochures/guides are excluded.

---

## 4. Explicitly Excluded Sources & Dependencies
To maintain a clean commercial-safe repository, the following were audited and **excluded**:
- **Feedzai Bank Account Fraud (BAF) Dataset** (`CC BY-NC-SA 4.0` — Non-Commercial restriction)
- **IEEE-CIS Fraud Detection Dataset** (Kaggle Competition Rules Section 7.A — Non-Commercial restriction)
- **PaySim Java Simulator (`EdgarLopezPhD/PaySim`)** (`GPL-3.0` — strong copyleft) & **PaySim1 Kaggle CSV** (account gate + `CC BY-SA 4.0` share-alike on adapted data)
- **`Qwen/Qwen2.5-3B`** (Custom Qwen Research License — Non-Commercial)
- **Microsoft Foundry Local CLI Binaries** (Proprietary Microsoft Software License Terms)
- **ParadeDB `pg_search`** (`AGPLv3`), **Grafana `k6`** (`AGPLv3`), **Redpanda Community** (`BSL 1.1`), **Arize Phoenix** (`ELv2`)
- **Legacy / Co-Authored FATF PDFs** (frontmatter copyright restrictions)
