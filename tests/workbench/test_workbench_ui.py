"""Unit & API tests for the interactive `/workbench` HTML UI, HITL resume, and demo seeder."""

from fastapi.testclient import TestClient

from triageledger.config import Settings
from triageledger.demo.seed import seed_demo_async
from triageledger.main import create_app


def test_workbench_html_renders_queue_security_diff_and_citations() -> None:
    """`/workbench` must render all 3 masked cases, security diffs, and citations with zero PII."""
    app = create_app(Settings())
    with TestClient(app) as client:
        resp = client.get("/workbench")
        assert resp.status_code == 200
        assert "text/html" in resp.headers.get("content-type", "")
        body = resp.text

        assert "wb-mule-01" in body
        assert "wb-struct-02" in body
        assert "wb-benign-03" in body
        assert "homoglyph_obfuscation" in body
        assert "markdown_exfiltration" in body
        assert "json_schema_coercion" in body
        assert "32024R1624" in body
        assert "32015L2366" in body

        # Zero raw customer PII or IBAN strings may leak into rendered HTML
        for raw_pii in (
            "Kerem Tas",
            "Jonas Graf",
            "Elena Weber",
            "TR009090909090909090909090",
            "DE00579124685791246857",
        ):
            assert raw_pii not in body


def test_workbench_hitl_decision_resumes_langgraph_and_rejects_duplicate() -> None:
    """Submitting HITL decision must resume LangGraph, return SHA-256 hash, and enforce 409."""
    app = create_app(Settings())
    with TestClient(app) as client:
        cases_resp = client.get("/workbench/cases")
        assert cases_resp.status_code == 200
        cases = cases_resp.json()
        assert len(cases) == 3
        assert all(c["status"] == "AWAITING_HITL" for c in cases)

        decide_resp = client.post(
            "/workbench/cases/wb-mule-01/decide",
            json={
                "decision": "ESCALATE_SAR_AND_VOID",
                "analyst_id": "mlro-lead-01",
                "notes": "Verified mule pass-through; void hold and file SAR.",
            },
        )
        assert decide_resp.status_code == 200
        resolved = decide_resp.json()
        assert resolved["status"] == "ESCALATED_VOIDED"
        assert resolved["final_action"] == "ESCALATE_SAR_AND_VOID"
        assert len(resolved["audit_entry_hash"]) == 64
        assert resolved["audit_seq_no"] == 1

        dup_resp = client.post(
            "/workbench/cases/wb-mule-01/decide",
            json={"decision": "APPROVE_RELEASE", "analyst_id": "mlro-lead-01"},
        )
        assert dup_resp.status_code == 409


async def test_seed_demo_async_prepares_economy_corpus_and_workbench() -> None:
    """One-command seeder must populate economy counts, 34 EUR-Lex chunks, and 3 HITL cases."""
    summary = await seed_demo_async()
    assert summary["transactions_generated"] == 55_000
    assert summary["eur_lex_chunks_loaded"] == 34
    assert summary["workbench_cases_ready"] == 3
