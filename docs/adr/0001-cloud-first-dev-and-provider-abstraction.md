# ADR 0001: Cloud-First Development Ergonomics & Pluggable LLM/DB Provider Abstraction

- **Status:** Accepted
- **Date:** 2026-12-02

## Context
The project must run smoothly for a solo developer on modest/low-spec local hardware while still demonstrating enterprise architecture suitable for both **EU-remote fintechs** and **Turkish banks** (where **BDDK BSEBY Article 25** and **Banking Law No. 5411 Article 73** restrict transmitting cleartext customer data to foreign cloud LLMs). Furthermore, CI runs on GitHub-hosted `ubuntu-latest` runners (4 vCPUs, 16 GB RAM, 14 GB SSD, zero GPU).

## Decision
1. **Cloud-First Development Profile:**
   - Include `.devcontainer/devcontainer.json` for zero-setup **GitHub Codespaces** development.
   - Support serverless cloud **PostgreSQL 16 + `pgvector`** (`Neon` / `Supabase`) via standard `DATABASE_URL` / `AGENT_RO_DATABASE_URL` connection strings, with Docker Compose as an optional local fallback.
   - Use **`fastembed` (`onnxruntime`)** with `BAAI/bge-small-en-v1.5` (`MIT`) and `Xenova/ms-marco-MiniLM-L-6-v2` (`Apache-2.0`) instead of `PyTorch` + `bge-m3`, keeping container images under ~450 MB and CPU embedding latency sub-50ms.
2. **Pluggable OpenAI-Compatible LLM Adapter (Three Modes):**
   - `cassette`: Deterministic fixture replay for `<90s` zero-key GitHub Actions CI and offline verification.
   - `gemini` / `groq` / `openrouter`: Free-tier OpenAI-compatible cloud inference for fast development on low-spec PCs (paired with **pre-LLM PII Vault tokenization**).
   - `ollama`: Local/on-prem runtime (`qwen3:4b` / `qwen3:8b`, `Apache-2.0`) satisfying Turkish **BDDK Art. 25** domestic data-residency requirements without changing application logic.

## Consequences
- **Positive:** Zero hardware bottleneck for development or recruiter demos; zero paid API requirements; clean separation between infrastructure placement and compliance guarantees.
- **Negative:** Requires maintaining a tiny provider factory and recording updated JSON cassettes whenever prompt schemas evolve.
