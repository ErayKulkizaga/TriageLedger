"""Unit & API tests for ISO 20022 camt.053, Four-Eyes Maker-Checker, and RBAC."""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from triageledger.compliance.iso20022 import parse_camt053_xml
from triageledger.config import Settings
from triageledger.ledger.settlement import camt053_to_settlement_records
from triageledger.main import create_app
from triageledger.security import ApiKeyAuthMiddleware

_SAMPLE_CAMT053 = """<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">
  <BkToCstmrStmt>
    <GrpHdr><MsgId>CAMT-MSG-2026-01</MsgId></GrpHdr>
    <Stmt>
      <Id>STMT-2026-12-04</Id>
      <Acct><Id><IBAN>DE00579124685791246857</IBAN></Id></Acct>
      <Ntry>
        <NtryRef>NTRY-001</NtryRef>
        <Amt Ccy="EUR">1250.50</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <BookgDt><Dt>2026-12-04</Dt></BookgDt>
        <NtryDtls><TxDtls>
          <Refs><EndToEndId>E2E-SETTLE-101</EndToEndId></Refs>
          <RmtInf><Ustrd>SEPA inbound settlement</Ustrd></RmtInf>
        </TxDtls></NtryDtls>
      </Ntry>
      <Ntry>
        <NtryRef>NTRY-002</NtryRef>
        <Amt Ccy="EUR">300.00</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <BookgDt><Dt>2026-12-04</Dt></BookgDt>
        <NtryDtls><TxDtls>
          <Refs><EndToEndId>E2E-SETTLE-102</EndToEndId></Refs>
        </TxDtls></NtryDtls>
      </Ntry>
    </Stmt>
  </BkToCstmrStmt>
</Document>
"""


def test_camt053_parser_extracts_minor_units_blocks_xxe_and_maps_to_recon_records() -> None:
    stmt = parse_camt053_xml(_SAMPLE_CAMT053)
    assert stmt.message_id == "CAMT-MSG-2026-01"
    assert stmt.statement_id == "STMT-2026-12-04"
    assert len(stmt.entries) == 2
    assert stmt.entries[0].amount_minor == 125_050
    assert stmt.entries[0].credit_debit == "CRDT"
    assert stmt.entries[1].amount_minor == 30_000
    assert stmt.entries[1].credit_debit == "DBIT"

    records = camt053_to_settlement_records(stmt)
    assert len(records) == 2
    assert records[0].external_tx_ref == "E2E-SETTLE-101"
    assert records[0].amount_minor == 125_050
    assert records[1].external_tx_ref == "E2E-SETTLE-102"

    with pytest.raises(ValueError, match="XXE"):
        parse_camt053_xml('<!DOCTYPE x [<!ENTITY e "1">]><Document/>')

    with pytest.raises(ValueError, match="finite|positive|bounds"):
        parse_camt053_xml(_SAMPLE_CAMT053.replace("1250.50", "NaN"))


def test_camt053_http_endpoint_masks_iban_and_totals_entries() -> None:
    app = create_app(Settings())
    with TestClient(app) as client:
        resp = client.post(
            "/v1/compliance/iso20022/camt053",
            content=_SAMPLE_CAMT053.encode("utf-8"),
            headers={"Content-Type": "application/xml"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["entry_count"] == 2
        assert body["total_credit_minor"] == 125_050
        assert body["total_debit_minor"] == 30_000
        assert "DE00579124685791246857" not in str(body)

        bad = client.post(
            "/v1/compliance/iso20022/camt053",
            content=b"<!DOCTYPE foo><Document/>",
            headers={"Content-Type": "application/xml"},
        )
        assert bad.status_code == 400


def test_four_eyes_maker_checker_blocks_self_approval_and_seals_dual_sha256_chain() -> None:
    app = create_app(Settings(public_demo_mode=True))
    with TestClient(app) as client:
        # Step 1: Maker proposes escalation
        prop = client.post(
            "/workbench/cases/wb-struct-02/maker-propose",
            json={
                "decision": "ESCALATE_SAR_AND_VOID",
                "analyst_id": "analyst-alice",
                "notes": "Sub-10k structuring pattern confirmed",
            },
        )
        assert prop.status_code == 200
        prop_data = prop.json()
        assert prop_data["status"] == "PENDING_CHECKER"
        assert prop_data["maker_id"] == "analyst-alice"
        assert prop_data["audit_seq_no"] == 1

        # Step 2a: Self-approval by the same analyst must fail with 403 Four-Eyes violation
        self_approve = client.post(
            "/workbench/cases/wb-struct-02/checker-approve",
            json={"checker_id": "analyst-alice", "notes": "trying to self-approve"},
        )
        assert self_approve.status_code == 403
        assert "Four-Eyes" in self_approve.json()["detail"]

        # Step 2b: Independent MLRO counter-signs -> resolves case & seals 2nd SHA-256 hash
        mlro = client.post(
            "/workbench/cases/wb-struct-02/checker-approve",
            json={"checker_id": "mlro-bob", "notes": "Dual-control counter-signed"},
        )
        assert mlro.status_code == 200
        mlro_data = mlro.json()
        assert mlro_data["status"] == "ESCALATED_VOIDED"
        assert mlro_data["maker_id"] == "analyst-alice"
        assert mlro_data["checker_id"] == "mlro-bob"
        assert mlro_data["audit_seq_no"] == 2

        verify = client.get("/workbench/audit/verify").json()
        assert verify["valid"] is True
        assert verify["checked_count"] == 2


def test_rbac_middleware_enforces_analyst_mlro_and_admin_roles() -> None:
    mini = FastAPI()
    mini.add_middleware(
        ApiKeyAuthMiddleware,
        role_tokens={
            "analyst": "tok-analyst",
            "mlro": "tok-mlro",
            "admin": "tok-admin",
        },
    )

    @mini.get("/v1/alerts")
    async def _alerts() -> dict[str, str]:
        return {"ok": "alerts"}

    @mini.post("/v1/risk/score")
    async def _score() -> dict[str, str]:
        return {"ok": "score"}

    @mini.post("/v1/holds/1/void")
    async def _void() -> dict[str, str]:
        return {"ok": "void"}

    @mini.post("/v1/accounts")
    async def _accounts() -> dict[str, str]:
        return {"ok": "accounts"}

    @mini.get("/metrics")
    async def _metrics() -> dict[str, str]:
        return {"ok": "metrics"}

    with TestClient(mini) as client:
        # Missing token -> 401
        assert client.get("/v1/alerts").status_code == 401

        # Analyst: allowed read + risk/score, forbidden on hold void, accounts, metrics
        h_analyst = {"X-API-Key": "tok-analyst"}
        assert client.get("/v1/alerts", headers=h_analyst).status_code == 200
        assert client.post("/v1/risk/score", headers=h_analyst).status_code == 200
        assert client.post("/v1/holds/1/void", headers=h_analyst).status_code == 403
        assert client.post("/v1/accounts", headers=h_analyst).status_code == 403
        assert client.get("/metrics", headers=h_analyst).status_code == 403

        # MLRO: allowed hold void, forbidden on admin accounts & metrics
        h_mlro = {"X-API-Key": "tok-mlro"}
        assert client.post("/v1/holds/1/void", headers=h_mlro).status_code == 200
        assert client.post("/v1/accounts", headers=h_mlro).status_code == 403
        assert client.get("/metrics", headers=h_mlro).status_code == 403

        # Admin: allowed everywhere
        h_admin = {"X-API-Key": "tok-admin"}
        assert client.post("/v1/accounts", headers=h_admin).status_code == 200
        assert client.get("/metrics", headers=h_admin).status_code == 200
