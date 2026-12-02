# ADR 0002: Immutable Double-Entry Ledger, Deterministic Lock Ordering & Snapshot Reconciliation

- **Status:** Accepted
- **Date:** 2026-12-02

## Context
Naive fintech prototypes store a single mutable `balance` column (`UPDATE accounts SET balance = balance - X`), losing audit history, breaking under concurrency, and corrupting accounting invariants on retries. At the same time, generic CRUD/idempotency boilerplate already exists in the author's prior billing work, so this ledger must focus sharply on banking-grade invariants within a lean 2.5-day build budget.

## Decision
1. **Integer Minor Units & Append-Only Journal:** Store all monetary values as `BIGINT` minor units (cents/kuruş) paired with ISO 4217 currency codes. All mutations write balanced `postings` under a `journal_entries` parent where `SUM(postings) == 0` per currency. `UPDATE` and `DELETE` privileges on `journal_entries` and `postings` are revoked from `ledger_app` at the PostgreSQL role level.
2. **Deterministic Pessimistic Lock Ordering:** Transfer execution uses `READ COMMITTED` with explicit ascending lock order: `SELECT ... FROM accounts WHERE id = ANY(:sorted_ids) ORDER BY id ASC FOR UPDATE`. Unlike Python-only list sorting with an unordered `IN (...)` clause, `ORDER BY id ASC` forces PostgreSQL to lock rows in identical order across concurrent `A -> B` and `B -> A` transfers, preventing `40P01` deadlocks without `SERIALIZABLE` (`40001`) retry storms.
3. **Payload-Hashed Idempotency:** Every mutating request persists `Idempotency-Key` + canonical request SHA-256 hash. Replays with identical hash return the stored response; mismatched payloads return `409 Conflict`.
4. **Snapshot-Isolated Reconciliation:** Periodic reconciliation runs under `REPEATABLE READ` bounded by a monotonic `watermark_entry_id` so concurrent live commits never trigger false-positive accounting breaks.

## Consequences
- **Positive:** Textbook auditability, provable zero-sum conservation, and zero `A <-> B` deadlocks under `Locust` contention.
- **Negative:** A single heavily shared platform fee account would serialize under `FOR UPDATE` at extreme scale; production scaling requires sharded fee sub-accounts (documented as a known trade-off).
