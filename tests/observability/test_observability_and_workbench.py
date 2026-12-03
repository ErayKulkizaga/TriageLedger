"""Unit tests for Phase 6 DORA observability, cardinality linter, and traced workbench."""

import json
from pathlib import Path

from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import format_trace_id
from prometheus_client import CollectorRegistry, Counter

from triageledger.config import Settings
from triageledger.demo.workbench import run_traced_workbench_async
from triageledger.main import create_app
from triageledger.observability import (
    add_span_processor,
    lint_metric_cardinality,
)


def test_prometheus_cardinality_linter_passes_and_catches_high_cardinality() -> None:
    """Real TRIAGELEDGER_REGISTRY must pass, while forbidden labels must fail loudly."""
    clean_report = lint_metric_cardinality()
    assert clean_report["passed"] is True
    assert clean_report["violations"] == []

    bad_registry = CollectorRegistry()
    bad_counter = Counter(
        "triageledger_bad_test_metric",
        "Test counter violating high-cardinality guardrails.",
        labelnames=("account_id", "iban"),
        registry=bad_registry,
    )
    bad_counter.labels(account_id="acc-123", iban="TR009090").inc()

    bad_report = lint_metric_cardinality(bad_registry)
    assert bad_report["passed"] is False
    assert len(bad_report["violations"]) >= 1
    assert any("account_id" in v for v in bad_report["violations"])


def test_w3c_traceparent_propagation_and_metrics_endpoint() -> None:
    """Middleware must preserve incoming trace IDs and expose Prometheus text metrics."""
    exporter = InMemorySpanExporter()
    add_span_processor(SimpleSpanProcessor(exporter))
    app = create_app(Settings())

    incoming_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
    incoming_tp = f"00-{incoming_trace_id}-00f067aa0ba902b7-01"

    with TestClient(app) as client:
        health_resp = client.get("/healthz", headers={"traceparent": incoming_tp})
        assert health_resp.status_code == 200
        assert incoming_trace_id in health_resp.headers.get("traceparent", "")

        metrics_resp = client.get("/metrics", headers={"traceparent": incoming_tp})
        assert metrics_resp.status_code == 200
        assert "triageledger_http_requests_total" in metrics_resp.text
        assert 'route="/healthz"' in metrics_resp.text

    spans = exporter.get_finished_spans()
    assert any(
        s.context is not None and format_trace_id(s.context.trace_id) == incoming_trace_id
        for s in spans
    )


def test_grafana_dashboard_and_prometheus_config_valid() -> None:
    """Observability artifacts must parse cleanly and cover DORA/RAG/Agent panels."""
    prom_path = Path("observability/prometheus.yml")
    grafana_path = Path("observability/grafana_dashboard.json")
    assert prom_path.exists()
    assert grafana_path.exists()

    prom_text = prom_path.read_text(encoding="utf-8")
    assert "/metrics" in prom_text
    assert "triageledger-api" in prom_text

    dashboard = json.loads(grafana_path.read_text(encoding="utf-8"))
    assert dashboard["uid"] == "triageledger-dora-v1"
    assert len(dashboard["panels"]) >= 5


async def test_e2e_traced_workbench_smoke() -> None:
    """Full traced demo must propagate one trace ID across all stages with clean cardinality."""
    report = await run_traced_workbench_async()
    assert report["trace_propagation_coverage"] == 1.0
    assert report["same_trace_id_verified"] is True
    assert report["span_count"] >= 7
    assert report["cardinality_lint_passed"] is True, report["cardinality_violations"]
    assert report["prometheus_active_series"] < 500
    assert report["hitl_final_action"] == "ESCALATE_SAR_AND_VOID"
    assert len(report["injection_flags"]) >= 1
