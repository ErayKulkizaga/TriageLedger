"""Apache Kafka publisher for the PostgreSQL `SKIP LOCKED` transactional outbox.

Uses `aiokafka` (Apache-2.0) to publish partition-keyed, idempotent domain events
from `outbox_events` to Apache Kafka (KRaft) topics with structured headers.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol

_TOPIC_SAFE_RE = re.compile(r"[^a-z0-9._-]+")


@dataclass(frozen=True, slots=True)
class KafkaOutboxConfig:
    """Runtime settings for Kafka outbox event publishing."""

    bootstrap_servers: str = "localhost:9092"
    topic_prefix: str = "triageledger.events"
    client_id: str = "triageledger-outbox-relay"
    acks: str = "all"
    enable_idempotence: bool = True
    request_timeout_ms: int = 10_000


@dataclass(frozen=True, slots=True)
class SerializedKafkaRecord:
    """Deterministic Kafka record derived from a PostgreSQL outbox row."""

    topic: str
    key: bytes
    value: bytes
    headers: list[tuple[str, bytes]]


class OutboxDispatcher(Protocol):
    """Async callable interface expected by `relay_outbox_batch`."""

    async def __call__(self, event_payload: dict[str, Any]) -> None: ...


def resolve_topic_name(topic_prefix: str, aggregate_type: str) -> str:
    """Map `(topic_prefix, aggregate_type)` to a safe, lowercase Kafka topic name."""
    clean_prefix = _TOPIC_SAFE_RE.sub("-", topic_prefix.strip().lower()).strip(".")
    clean_agg = _TOPIC_SAFE_RE.sub("-", aggregate_type.strip().lower()).strip(".")
    if not clean_agg:
        clean_agg = "domain"
    return f"{clean_prefix}.{clean_agg}" if clean_prefix else clean_agg


def serialize_outbox_record(
    event: dict[str, Any],
    *,
    topic_prefix: str = "triageledger.events",
) -> SerializedKafkaRecord:
    """Serialize an outbox row into a partition-keyed Kafka record with trace headers.

    Partition key is `aggregate_id` so all events for the same ledger transfer, hold,
    or compliance case preserve strict per-aggregate ordering within a Kafka partition.
    """
    aggregate_type = str(event["aggregate_type"])
    aggregate_id = str(event["aggregate_id"])
    event_type = str(event["event_type"])
    idempotency_key = str(event["idempotency_key"])
    outbox_id = int(event["id"])

    envelope = {
        "schema_version": "1.0",
        "outbox_id": outbox_id,
        "aggregate_type": aggregate_type,
        "aggregate_id": aggregate_id,
        "event_type": event_type,
        "idempotency_key": idempotency_key,
        "published_at": datetime.now(UTC).isoformat(),
        "payload": event.get("payload_json", {}),
    }

    topic = resolve_topic_name(topic_prefix, aggregate_type)
    headers: list[tuple[str, bytes]] = [
        ("event_type", event_type.encode("utf-8")),
        ("aggregate_type", aggregate_type.encode("utf-8")),
        ("idempotency_key", idempotency_key.encode("utf-8")),
        ("outbox_id", str(outbox_id).encode("utf-8")),
        ("content_type", b"application/json"),
    ]
    return SerializedKafkaRecord(
        topic=topic,
        key=aggregate_id.encode("utf-8"),
        value=json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode("utf-8"),
        headers=headers,
    )


class KafkaOutboxPublisher:
    """Async Apache Kafka producer backed by `aiokafka.AIOKafkaProducer`."""

    def __init__(
        self,
        config: KafkaOutboxConfig,
        *,
        producer: Any | None = None,
    ) -> None:
        self._config = config
        self._producer: Any | None = producer
        self._started = producer is not None

    async def start(self) -> None:
        """Initialize and connect the underlying `AIOKafkaProducer`."""
        if self._started:
            return
        from aiokafka import AIOKafkaProducer  # lazy import keeps cold-start fast

        self._producer = AIOKafkaProducer(
            bootstrap_servers=self._config.bootstrap_servers,
            client_id=self._config.client_id,
            acks=self._config.acks,
            enable_idempotence=self._config.enable_idempotence,
            request_timeout_ms=self._config.request_timeout_ms,
        )
        await self._producer.start()
        self._started = True

    async def stop(self) -> None:
        """Flush buffered messages and close the producer cleanly."""
        if self._producer is not None and self._started:
            await self._producer.stop()
            self._started = False

    async def __aenter__(self) -> KafkaOutboxPublisher:
        await self.start()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.stop()

    async def publish(self, event_payload: dict[str, Any]) -> SerializedKafkaRecord:
        """Serialize and publish a single outbox event synchronously to Kafka."""
        if self._producer is None or not self._started:
            raise RuntimeError("KafkaOutboxPublisher must be started before publishing.")
        record = serialize_outbox_record(
            event_payload,
            topic_prefix=self._config.topic_prefix,
        )
        await self._producer.send_and_wait(
            record.topic,
            value=record.value,
            key=record.key,
            headers=record.headers,
        )
        return record

    async def __call__(self, event_payload: dict[str, Any]) -> None:
        """Make publisher directly usable as `relay_outbox_batch(..., dispatcher=publisher)`."""
        await self.publish(event_payload)


@dataclass
class InMemoryKafkaPublisher:
    """Deterministic in-memory sink for unit tests and local dry runs without a broker."""

    topic_prefix: str = "triageledger.events"
    records: list[SerializedKafkaRecord] = field(default_factory=list)
    fail_on_event_types: set[str] = field(default_factory=set)

    async def __call__(self, event_payload: dict[str, Any]) -> None:
        if str(event_payload.get("event_type", "")) in self.fail_on_event_types:
            raise ConnectionError("Simulated Kafka broker transient failure")
        record = serialize_outbox_record(event_payload, topic_prefix=self.topic_prefix)
        self.records.append(record)
