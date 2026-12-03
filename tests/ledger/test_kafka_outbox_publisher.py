"""Unit tests for the Apache Kafka transactional outbox publisher."""

import json
from typing import Any

import pytest

from triageledger.ledger.kafka_publisher import (
    InMemoryKafkaPublisher,
    KafkaOutboxConfig,
    KafkaOutboxPublisher,
    resolve_topic_name,
    serialize_outbox_record,
)


class _StubAIOKafkaProducer:
    """Minimal async stub matching `AIOKafkaProducer.send_and_wait` / `stop`."""

    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []
        self.stopped = False

    async def send_and_wait(
        self,
        topic: str,
        *,
        value: bytes,
        key: bytes,
        headers: list[tuple[str, bytes]],
    ) -> None:
        self.sent.append({"topic": topic, "value": value, "key": key, "headers": headers})

    async def stop(self) -> None:
        self.stopped = True


def test_resolve_topic_name_sanitizes_aggregate_type() -> None:
    assert resolve_topic_name("triageledger.events", "LedgerHold") == (
        "triageledger.events.ledgerhold"
    )
    assert resolve_topic_name("triageledger.events", "compliance case/SAR") == (
        "triageledger.events.compliance-case-sar"
    )
    assert resolve_topic_name("triageledger.events", "") == "triageledger.events.domain"


def test_serialize_outbox_record_uses_aggregate_id_as_partition_key() -> None:
    record = serialize_outbox_record(
        {
            "id": 42,
            "aggregate_type": "ledger_hold",
            "aggregate_id": "hold-9981",
            "event_type": "hold.voided",
            "idempotency_key": "idem-hold-9981-void",
            "payload_json": {"amount_minor": 485000, "currency": "EUR"},
        },
        topic_prefix="triageledger.events",
    )
    assert record.topic == "triageledger.events.ledger_hold"
    assert record.key == b"hold-9981"

    decoded = json.loads(record.value.decode("utf-8"))
    assert decoded["schema_version"] == "1.0"
    assert decoded["outbox_id"] == 42
    assert decoded["aggregate_id"] == "hold-9981"
    assert decoded["event_type"] == "hold.voided"
    assert decoded["payload"]["amount_minor"] == 485000

    header_map = dict(record.headers)
    assert header_map["event_type"] == b"hold.voided"
    assert header_map["idempotency_key"] == b"idem-hold-9981-void"
    assert header_map["content_type"] == b"application/json"


async def test_kafka_outbox_publisher_dispatches_via_producer_stub() -> None:
    stub = _StubAIOKafkaProducer()
    config = KafkaOutboxConfig(bootstrap_servers="kafka:9092", topic_prefix="bank.aml")
    async with KafkaOutboxPublisher(config, producer=stub) as publisher:
        await publisher(
            {
                "id": 7,
                "aggregate_type": "compliance_case",
                "aggregate_id": "wb-mule-01",
                "event_type": "case.escalated_sar",
                "idempotency_key": "idem-wb-mule-01",
                "payload_json": {"decision": "ESCALATE_SAR_AND_VOID"},
            }
        )

    assert len(stub.sent) == 1
    msg = stub.sent[0]
    assert msg["topic"] == "bank.aml.compliance_case"
    assert msg["key"] == b"wb-mule-01"
    assert stub.stopped is True


async def test_in_memory_kafka_publisher_records_and_simulates_failure() -> None:
    sink = InMemoryKafkaPublisher(fail_on_event_types={"hold.poison"})
    await sink(
        {
            "id": 1,
            "aggregate_type": "transfer",
            "aggregate_id": "tx-001",
            "event_type": "transfer.posted",
            "idempotency_key": "idem-tx-001",
            "payload_json": {"amount_minor": 12000},
        }
    )
    assert len(sink.records) == 1
    assert sink.records[0].topic == "triageledger.events.transfer"

    with pytest.raises(ConnectionError, match="transient failure"):
        await sink(
            {
                "id": 2,
                "aggregate_type": "ledger_hold",
                "aggregate_id": "hold-002",
                "event_type": "hold.poison",
                "idempotency_key": "idem-hold-002",
                "payload_json": {},
            }
        )
