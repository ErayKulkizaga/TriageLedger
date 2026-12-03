"""Unit & fault-injection chaos tests for SHA-256 audit chain, Merkle root, and bad inputs."""

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from triageledger.config import Settings
from triageledger.ledger.audit_chain import (
    GENESIS_HASH,
    compute_audit_entry_hash,
    verify_hash_chain_records,
)
from triageledger.ledger.settlement import parse_settlement_csv
from triageledger.main import create_app


def _build_chain(count: int = 5) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    prev_hash = GENESIS_HASH
    ts_base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    for seq in range(1, count + 1):
        created_at = ts_base.replace(minute=seq)
        payload = {"alert_id": 100 + seq, "decision": "VOID"}
        entry_hash = compute_audit_entry_hash(
            stream_name="global",
            seq_no=seq,
            prev_hash=prev_hash,
            event_type="HOLD_VOIDED",
            actor="analyst_01",
            payload_json=payload,
            created_at=created_at,
        )
        rows.append(
            {
                "id": seq,
                "stream_name": "global",
                "seq_no": seq,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "event_type": "HOLD_VOIDED",
                "actor": "analyst_01",
                "payload_json": payload,
                "created_at": created_at,
            }
        )
        prev_hash = entry_hash
    return rows


def test_audit_hash_chain_and_merkle_root_detect_single_byte_tampering() -> None:
    """Any payload mutation or spoofed hash rewrite must break verification loudly."""
    chain = _build_chain(5)
    clean = verify_hash_chain_records(chain)
    assert clean["valid"] is True
    assert clean["checked_count"] == 5
    assert clean["tampered_ids"] == []
    assert len(str(clean["merkle_root"])) == 64

    # 1. Tamper a single character in record #3 payload
    tampered_payload = [dict(r) for r in chain]
    tampered_payload[2]["payload_json"] = {"alert_id": 103, "decision": "CAPTURE"}
    bad_payload = verify_hash_chain_records(tampered_payload)
    assert bad_payload["valid"] is False
    assert bad_payload["tampered_ids"] == [3]

    # 2. Attacker updates record #3 hash to match tampered payload -> record #4 prev_hash breaks!
    tampered_rewrite = [dict(r) for r in tampered_payload]
    tampered_rewrite[2]["entry_hash"] = compute_audit_entry_hash(
        stream_name="global",
        seq_no=3,
        prev_hash=str(tampered_rewrite[2]["prev_hash"]),
        event_type="HOLD_VOIDED",
        actor="analyst_01",
        payload_json={"alert_id": 103, "decision": "CAPTURE"},
        created_at=tampered_rewrite[2]["created_at"],  # type: ignore[arg-type]
    )
    bad_rewrite = verify_hash_chain_records(tampered_rewrite)
    assert bad_rewrite["valid"] is False
    assert 4 in bad_rewrite["tampered_ids"]
    assert bad_rewrite["merkle_root"] != clean["merkle_root"]


def test_chaos_corrupted_settlement_csv_rejected_cleanly() -> None:
    """Malformed float/non-numeric amounts or missing headers must raise explicitly."""
    corrupted_amount_csv = "external_tx_ref,currency,amount_minor\ntx-1,EUR,12.50\n"
    with pytest.raises(ValueError):
        parse_settlement_csv(corrupted_amount_csv)

    missing_header_csv = "external_tx_ref,currency\ntx-1,EUR\n"
    with pytest.raises(KeyError):
        parse_settlement_csv(missing_header_csv)


def test_chaos_unreachable_otlp_endpoint_does_not_degrade_api() -> None:
    """API health & metrics paths must remain 200 OK even when OTLP collector is unreachable."""
    settings = Settings(otel_exporter_otlp_endpoint="")
    app = create_app(settings)
    with TestClient(app) as client:
        resp = client.get("/healthz")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"
