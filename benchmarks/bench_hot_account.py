"""Empirical hot-account contention benchmark: single fee account vs 8 sharded sub-accounts."""

import asyncio
import json
import time
import uuid
from pathlib import Path

from triageledger.config import Settings
from triageledger.db import create_rw_engine
from triageledger.ledger.schemas import CreateAccountRequest, TransferRequest
from triageledger.ledger.service import create_account, post_transfer
from triageledger.ledger.sharding import create_fee_shards, pick_fee_shard, sweep_fee_shards


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, int(round((pct / 100.0) * (len(sorted_values) - 1))))
    return round(sorted_values[idx], 2)


async def _run_batch(num_transfers: int = 80) -> dict[str, object]:
    settings = Settings()
    engine = create_rw_engine(settings.database_url)
    prefix = f"bench-{uuid.uuid4().hex[:8]}"
    try:
        treasury = await create_account(
            engine,
            CreateAccountRequest(
                external_ref=f"{prefix}-treasury",
                currency="EUR",
                account_type="system",
            ),
        )
        single_fee = await create_account(
            engine,
            CreateAccountRequest(
                external_ref=f"{prefix}-single-fee",
                currency="EUR",
                account_type="customer",
            ),
        )
        master_fee, shard_ids = await create_fee_shards(engine, f"{prefix}-sharded", "EUR", 8)

        senders: list[int] = []
        for idx in range(16):
            acc = await create_account(
                engine,
                CreateAccountRequest(
                    external_ref=f"{prefix}-sender-{idx}",
                    currency="EUR",
                    account_type="customer",
                ),
            )
            await post_transfer(
                engine,
                TransferRequest(
                    source_account_id=treasury.id,
                    dest_account_id=acc.id,
                    currency="EUR",
                    amount_minor=100_000,
                ),
                idempotency_key=f"{prefix}-fund-{idx}",
            )
            senders.append(acc.id)

        async def _timed_transfer(src: int, dst: int, key: str) -> float:
            t0 = time.perf_counter()
            await post_transfer(
                engine,
                TransferRequest(
                    source_account_id=src,
                    dest_account_id=dst,
                    currency="EUR",
                    amount_minor=100,
                ),
                idempotency_key=key,
            )
            return (time.perf_counter() - t0) * 1000.0

        t_single_start = time.perf_counter()
        single_latencies = sorted(
            await asyncio.gather(
                *[
                    _timed_transfer(
                        senders[i % len(senders)],
                        single_fee.id,
                        f"{prefix}-single-{i}",
                    )
                    for i in range(num_transfers)
                ]
            )
        )
        single_elapsed = time.perf_counter() - t_single_start

        t_shard_start = time.perf_counter()
        shard_latencies = sorted(
            await asyncio.gather(
                *[
                    _timed_transfer(
                        senders[i % len(senders)],
                        pick_fee_shard(shard_ids, f"{prefix}-shard-{i}"),
                        f"{prefix}-shard-{i}",
                    )
                    for i in range(num_transfers)
                ]
            )
        )
        shard_elapsed = time.perf_counter() - t_shard_start
        swept = await sweep_fee_shards(engine, shard_ids, master_fee, "EUR", f"{prefix}-sweep")

        return {
            "num_transfers": num_transfers,
            "single_fee_account": {
                "tps": round(num_transfers / single_elapsed, 2),
                "p50_ms": _percentile(single_latencies, 50),
                "p95_ms": _percentile(single_latencies, 95),
                "p99_ms": _percentile(single_latencies, 99),
            },
            "sharded_fee_accounts_8x": {
                "tps": round(num_transfers / shard_elapsed, 2),
                "p50_ms": _percentile(shard_latencies, 50),
                "p95_ms": _percentile(shard_latencies, 95),
                "p99_ms": _percentile(shard_latencies, 99),
                "swept_minor": swept,
            },
        }
    finally:
        await engine.dispose()


def main() -> None:
    report = asyncio.run(_run_batch())
    out_dir = Path("benchmarks/results")
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "hot_account.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
