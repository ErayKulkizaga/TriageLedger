"""Sharded fee sub-accounts and periodic sweep to alleviate hot-account contention."""

import uuid
import zlib

from sqlalchemy.ext.asyncio import AsyncEngine

from triageledger.ledger.schemas import CreateAccountRequest, TransferRequest
from triageledger.ledger.service import create_account, get_account, post_transfer


async def create_fee_shards(
    engine: AsyncEngine,
    prefix: str,
    currency: str,
    num_shards: int = 8,
) -> tuple[int, list[int]]:
    """Create one master fee account and N sharded sub-accounts."""
    master = await create_account(
        engine,
        CreateAccountRequest(
            external_ref=f"{prefix}-master",
            currency=currency,
            account_type="customer",
        ),
    )
    shard_ids: list[int] = []
    for idx in range(num_shards):
        shard = await create_account(
            engine,
            CreateAccountRequest(
                external_ref=f"{prefix}-shard-{idx}",
                currency=currency,
                account_type="customer",
            ),
        )
        shard_ids.append(shard.id)
    return master.id, shard_ids


def pick_fee_shard(shard_ids: list[int], routing_key: str) -> int:
    """Deterministically map a routing key (e.g. Idempotency-Key) to a shard account ID."""
    if not shard_ids:
        raise ValueError("shard_ids must not be empty")
    index = zlib.crc32(routing_key.encode("utf-8")) % len(shard_ids)
    return shard_ids[index]


async def sweep_fee_shards(
    engine: AsyncEngine,
    shard_ids: list[int],
    master_account_id: int,
    currency: str,
    idempotency_prefix: str = "fee-sweep",
) -> int:
    """Sweep all positive shard balances into the master fee account."""
    total_swept = 0
    for shard_id in shard_ids:
        shard = await get_account(engine, shard_id)
        sweepable = shard.available_balance_minor
        if sweepable <= 0:
            continue
        await post_transfer(
            engine,
            TransferRequest(
                source_account_id=shard_id,
                dest_account_id=master_account_id,
                currency=currency,
                amount_minor=sweepable,
                description="periodic fee shard sweep",
            ),
            idempotency_key=f"{idempotency_prefix}:{shard_id}:{uuid.uuid4().hex[:8]}",
        )
        total_swept += sweepable
    return total_swept
