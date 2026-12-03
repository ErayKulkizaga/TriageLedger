"""SHA-256 tamper-evident hash-chained audit ledger & Merkle checkpoint verifier."""

import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import BigInteger, DateTime, String, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.orm import Mapped, mapped_column

from triageledger.db import Base

GENESIS_HASH: str = "0" * 64


class AuditHashChainEntry(Base):
    """ORM model for tamper-evident cryptographic audit ledger streams."""

    __tablename__ = "audit_hash_chain"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    stream_name: Mapped[str] = mapped_column(String(64), nullable=False)
    seq_no: Mapped[int] = mapped_column(BigInteger, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


def _canonical_ts(value: datetime | str) -> str:
    dt = datetime.fromisoformat(value) if isinstance(value, str) else value
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat(timespec="microseconds")


def compute_audit_entry_hash(
    *,
    stream_name: str,
    seq_no: int,
    prev_hash: str,
    event_type: str,
    actor: str,
    payload_json: Mapping[str, Any],
    created_at: datetime | str,
) -> str:
    """Compute canonical SHA-256 hash linking an audit record to its predecessor."""
    envelope = {
        "stream_name": stream_name,
        "seq_no": int(seq_no),
        "prev_hash": prev_hash,
        "event_type": event_type,
        "actor": actor,
        "payload_json": payload_json,
        "created_at": _canonical_ts(created_at),
    }
    serialized = json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def compute_merkle_root(hashes: Sequence[str]) -> str:
    """Compute binary SHA-256 Merkle root over an ordered sequence of entry hashes."""
    if not hashes:
        return GENESIS_HASH
    level = list(hashes)
    while len(level) > 1:
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            combined = hashlib.sha256(f"{left}:{right}".encode("ascii")).hexdigest()
            next_level.append(combined)
        level = next_level
    return level[0]


def verify_hash_chain_records(records: Sequence[Mapping[Any, Any]]) -> dict[str, Any]:
    """Verify monotonic seq_no, prev_hash continuity, and SHA-256 digest of every entry."""
    expected_prev = GENESIS_HASH
    expected_seq = 1
    tampered_ids: list[int] = []
    hashes: list[str] = []

    for row in records:
        row_id = int(row["id"])
        seq_no = int(row["seq_no"])
        prev_hash = str(row["prev_hash"])
        entry_hash = str(row["entry_hash"])
        recomputed = compute_audit_entry_hash(
            stream_name=str(row["stream_name"]),
            seq_no=seq_no,
            prev_hash=prev_hash,
            event_type=str(row["event_type"]),
            actor=str(row["actor"]),
            payload_json=row["payload_json"],
            created_at=row["created_at"],
        )
        if seq_no != expected_seq or prev_hash != expected_prev or entry_hash != recomputed:
            tampered_ids.append(row_id)
        hashes.append(entry_hash)
        expected_prev = entry_hash
        expected_seq = seq_no + 1

    return {
        "valid": len(tampered_ids) == 0,
        "checked_count": len(records),
        "tampered_ids": tampered_ids,
        "merkle_root": compute_merkle_root(hashes),
        "head_hash": hashes[-1] if hashes else GENESIS_HASH,
    }


async def append_chained_audit_event(
    engine: AsyncEngine,
    *,
    stream_name: str = "global",
    event_type: str,
    actor: str,
    payload_json: dict[str, Any],
) -> dict[str, Any]:
    """Append a serialized, SHA-256 hash-chained audit record inside a Postgres advisory lock."""
    created_at = datetime.now(UTC)
    async with engine.begin() as conn:
        await conn.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:stream_name)::bigint)"),
            {"stream_name": stream_name},
        )
        tail = (
            await conn.execute(
                text(
                    "SELECT seq_no, entry_hash FROM audit_hash_chain "
                    "WHERE stream_name = :stream_name ORDER BY seq_no DESC LIMIT 1"
                ),
                {"stream_name": stream_name},
            )
        ).first()
        seq_no = int(tail[0]) + 1 if tail is not None else 1
        prev_hash = str(tail[1]) if tail is not None else GENESIS_HASH
        entry_hash = compute_audit_entry_hash(
            stream_name=stream_name,
            seq_no=seq_no,
            prev_hash=prev_hash,
            event_type=event_type,
            actor=actor,
            payload_json=payload_json,
            created_at=created_at,
        )
        row = (
            (
                await conn.execute(
                    text(
                        "INSERT INTO audit_hash_chain "
                        "(stream_name, seq_no, prev_hash, entry_hash, event_type, actor, "
                        "payload_json, created_at) "
                        "VALUES (:stream_name, :seq_no, :prev_hash, :entry_hash, :event_type, "
                        ":actor, CAST(:payload_json AS jsonb), :created_at) "
                        "RETURNING id, stream_name, seq_no, prev_hash, entry_hash, created_at"
                    ),
                    {
                        "stream_name": stream_name,
                        "seq_no": seq_no,
                        "prev_hash": prev_hash,
                        "entry_hash": entry_hash,
                        "event_type": event_type,
                        "actor": actor,
                        "payload_json": json.dumps(payload_json),
                        "created_at": created_at,
                    },
                )
            )
            .mappings()
            .one()
        )
    return {
        "id": int(row["id"]),
        "stream_name": str(row["stream_name"]),
        "seq_no": int(row["seq_no"]),
        "prev_hash": str(row["prev_hash"]),
        "entry_hash": str(row["entry_hash"]),
        "created_at": _canonical_ts(row["created_at"]),
    }


async def verify_audit_chain_pg(
    engine: AsyncEngine,
    *,
    stream_name: str = "global",
) -> dict[str, Any]:
    """Verify full cryptographic integrity and Merkle root of an audit stream in Postgres."""
    async with engine.connect() as conn:
        rows = (
            (
                await conn.execute(
                    text(
                        "SELECT id, stream_name, seq_no, prev_hash, entry_hash, "
                        "event_type, actor, payload_json, created_at "
                        "FROM audit_hash_chain WHERE stream_name = :stream_name "
                        "ORDER BY seq_no ASC"
                    ),
                    {"stream_name": stream_name},
                )
            )
            .mappings()
            .all()
        )
    report = verify_hash_chain_records(rows)
    report["stream_name"] = stream_name
    return report
