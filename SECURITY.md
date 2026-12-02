# Security Policy

## Scope & Data Disclaimer
**TriageLedger** is an engineering portfolio and reference architecture for financial-crime triage, immutable double-entry accounting, and guardrailed AI workflows.
- **Zero Real Data:** This repository contains **zero** real customer records, IBANs, payment cards, or production bank data. All datasets are deterministically synthesized.
- **Read-Only AI Agent Guarantee:** The `LangGraph` copilot and `MCPServer` tools operate exclusively over a PostgreSQL `SELECT`-only role (`agent_ro` with `default_transaction_read_only = on`). Even under successful prompt injection, the agent cannot execute money movement or ledger mutations.

## Threat Mitigations Built Into This Repository
See [docs/threat_model.md](docs/threat_model.md) for the full threat analysis mapped to **OWASP Top 10 for LLM Applications (2025)**:
- **Indirect Prompt Injection (`LLM01`):** Attacker-controlled `transaction.memo` and `counterparty_name` fields are sanitized, isolated inside untrusted delimiters, and verified against adversarial test cases.
- **Sensitive Information Disclosure (`LLM02`):** Pre-LLM PII Vault tokenization masks identifiers (`SUBJECT_01`, `IBAN_MASKED_A`) before inference or tracing, supporting **Turkish BDDK Art. 25** data-residency profiles.
- **Excessive Agency (`LLM06`):** Enforced at both the MCP tool schema layer and PostgreSQL role permission layer.
- **Misinformation (`LLM09`):** A deterministic post-generation verifier asserts exact equality of every currency minor-unit figure, transaction ID, and statutory article against tool outputs before analyst review.

## Reporting a Vulnerability
If you discover a security flaw, secret leak, or guardrail bypass in this repository:
1. **Do not** open a public issue with exploit details for live credentials.
2. Open a private GitHub Security Advisory on `ErayKulkizaga/TriageLedger` (or contact the maintainer via the repository profile).
3. Include minimal reproduction steps and expected vs. actual behavior.
