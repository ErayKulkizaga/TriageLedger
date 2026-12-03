"""DORA observability primitives: OpenTelemetry tracing and low-cardinality Prometheus metrics."""

from triageledger.observability.metrics import (
    AGENT_GUARDRAIL_EVENTS_TOTAL,
    FORBIDDEN_HIGH_CARDINALITY_LABELS,
    HOLD_TRANSITIONS_TOTAL,
    HTTP_REQUEST_DURATION_SECONDS,
    HTTP_REQUESTS_TOTAL,
    RAG_QUERIES_TOTAL,
    RISK_DECISIONS_TOTAL,
    TRIAGELEDGER_REGISTRY,
    lint_metric_cardinality,
    record_agent_guardrail_event,
    record_hold_transition,
    record_rag_query,
    record_risk_decision,
    render_prometheus_metrics,
)
from triageledger.observability.telemetry import (
    ObservabilityMiddleware,
    add_span_processor,
    configure_telemetry,
    format_traceparent,
    get_tracer,
    start_stage_span,
)

__all__ = [
    "AGENT_GUARDRAIL_EVENTS_TOTAL",
    "FORBIDDEN_HIGH_CARDINALITY_LABELS",
    "HOLD_TRANSITIONS_TOTAL",
    "HTTP_REQUEST_DURATION_SECONDS",
    "HTTP_REQUESTS_TOTAL",
    "ObservabilityMiddleware",
    "RAG_QUERIES_TOTAL",
    "RISK_DECISIONS_TOTAL",
    "TRIAGELEDGER_REGISTRY",
    "add_span_processor",
    "configure_telemetry",
    "format_traceparent",
    "get_tracer",
    "lint_metric_cardinality",
    "record_agent_guardrail_event",
    "record_hold_transition",
    "record_rag_query",
    "record_risk_decision",
    "render_prometheus_metrics",
    "start_stage_span",
]
