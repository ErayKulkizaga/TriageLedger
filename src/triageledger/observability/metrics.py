"""Low-cardinality Prometheus metrics and cardinality linter for TriageLedger."""

from typing import Any

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Histogram,
    generate_latest,
)

TRIAGELEDGER_REGISTRY = CollectorRegistry(auto_describe=True)

FORBIDDEN_HIGH_CARDINALITY_LABELS: frozenset[str] = frozenset(
    {
        "account_id",
        "tx_id",
        "alert_id",
        "iban",
        "user_id",
        "customer_id",
        "request_id",
        "idempotency_key",
        "trace_id",
        "thread_id",
        "ip",
        "device_id",
    }
)

HTTP_REQUESTS_TOTAL = Counter(
    "triageledger_http_requests_total",
    "Total HTTP requests processed by TriageLedger API.",
    labelnames=("method", "route", "status_class"),
    registry=TRIAGELEDGER_REGISTRY,
)

HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "triageledger_http_request_duration_seconds",
    "HTTP request latency in seconds grouped by method and route template.",
    labelnames=("method", "route"),
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
    registry=TRIAGELEDGER_REGISTRY,
)

RISK_DECISIONS_TOTAL = Counter(
    "triageledger_risk_decisions_total",
    "Total fraud/AML scoring decisions by 3-band routing outcome.",
    labelnames=("decision_band",),
    registry=TRIAGELEDGER_REGISTRY,
)

HOLD_TRANSITIONS_TOTAL = Counter(
    "triageledger_hold_transitions_total",
    "Total two-phase pending hold lifecycle transitions.",
    labelnames=("action",),
    registry=TRIAGELEDGER_REGISTRY,
)

AGENT_GUARDRAIL_EVENTS_TOTAL = Counter(
    "triageledger_agent_guardrail_events_total",
    "Total LangGraph copilot guardrail checks and enforcement events.",
    labelnames=("event_type",),
    registry=TRIAGELEDGER_REGISTRY,
)

RAG_QUERIES_TOTAL = Counter(
    "triageledger_rag_queries_total",
    "Total EUR-Lex regulatory retrieval queries by mode and abstention flag.",
    labelnames=("mode", "abstained"),
    registry=TRIAGELEDGER_REGISTRY,
)


def record_risk_decision(decision_band: str) -> None:
    """Increment the low-cardinality risk decision counter."""
    RISK_DECISIONS_TOTAL.labels(decision_band=decision_band).inc()


def record_hold_transition(action: str) -> None:
    """Increment the two-phase pending hold lifecycle counter."""
    HOLD_TRANSITIONS_TOTAL.labels(action=action).inc()


def record_agent_guardrail_event(event_type: str) -> None:
    """Increment the agent guardrail event counter."""
    AGENT_GUARDRAIL_EVENTS_TOTAL.labels(event_type=event_type).inc()


def record_rag_query(mode: str, *, abstained: bool) -> None:
    """Increment the regulatory RAG retrieval counter."""
    RAG_QUERIES_TOTAL.labels(mode=mode, abstained=str(abstained).lower()).inc()


def lint_metric_cardinality(
    registry: CollectorRegistry = TRIAGELEDGER_REGISTRY,
    *,
    max_active_series: int = 200,
    forbidden_labels: frozenset[str] = FORBIDDEN_HIGH_CARDINALITY_LABELS,
) -> dict[str, Any]:
    """Audit Prometheus metrics for forbidden unbounded labels and excessive series counts."""
    violations: list[str] = []
    active_series = 0
    metrics_checked = 0

    for family in registry.collect():
        metrics_checked += 1
        for sample in family.samples:
            active_series += 1
            bad_labels = sorted(set(sample.labels.keys()) & forbidden_labels)
            if bad_labels:
                violations.append(
                    f"{sample.name} uses forbidden high-cardinality labels {bad_labels}"
                )

    if active_series > max_active_series:
        violations.append(
            f"active_series={active_series} exceeds max_active_series={max_active_series}"
        )

    deduped_violations = list(dict.fromkeys(violations))
    return {
        "passed": len(deduped_violations) == 0,
        "violations": deduped_violations,
        "active_series": active_series,
        "metrics_checked": metrics_checked,
    }


def render_prometheus_metrics(
    registry: CollectorRegistry = TRIAGELEDGER_REGISTRY,
) -> tuple[bytes, str]:
    """Serialize the metrics registry in Prometheus exposition format."""
    return generate_latest(registry), CONTENT_TYPE_LATEST
