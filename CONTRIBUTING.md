# Contributing to TriageLedger

Thank you for contributing to **TriageLedger**. Every change must preserve accounting invariants, data privacy, reproducible evaluations, and commercial-safe licensing.

## Branching & Commit Convention
- Branch from `main` using descriptive prefixes:
  - `feat/<scope>` for new capabilities
  - `fix/<scope>` for bug fixes
  - `docs/<scope>` for documentation or ADRs
  - `eval/<scope>` for benchmark or evaluation harness updates
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).

## Code Quality Gates
Before opening a pull request, ensure the following pass cleanly:
1. **Lint & Format:** `ruff check .` and `ruff format --check .`
2. **Type Checking:** `pyright`
3. **Tests:** `pytest` (including PostgreSQL integration and concurrency tests)
4. **Secret Hygiene:** Never commit `.env`, API keys, or tokens (`Gitleaks` runs on every PR).

## Domain & Data Integrity Rules
1. **No Real Personal or Financial Data:** All accounts, IBANs (e.g., `TR00...` / `DE00...` reserved test patterns), names, and transactions must be synthetic.
2. **Read-Only AI Guarantee:** Any new MCP tool or LangGraph node must use the `agent_ro` (`SELECT`-only) database role and never mutate ledger balances or postings.
3. **Reproducible Numbers Only:** Every benchmark table or CV metric in `README.md` or `docs/` must come directly from an executable script in `benchmarks/` or `evals/`. Unmeasured estimates are strictly forbidden.
4. **Commercial-Safe Dependencies:** Do not introduce `AGPLv3`, `GPL-3.0`, `BSL 1.1`, `ELv2`, or non-commercial (`CC BY-NC-*`, `Qwen2.5-3B`) dependencies or datasets. Document all new third-party notices in `THIRD_PARTY_NOTICES.md`.
