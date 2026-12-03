"""OpenTelemetry tracing configuration and W3C traceparent FastAPI middleware."""

import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import SpanProcessor, TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.trace import Span, SpanKind, Status, StatusCode, format_span_id, format_trace_id
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from triageledger.observability.metrics import (
    HTTP_REQUEST_DURATION_SECONDS,
    HTTP_REQUESTS_TOTAL,
)

_PROPAGATOR = TraceContextTextMapPropagator()
_CONFIGURED_OTLP_ENDPOINTS: set[str] = set()
_KNOWN_FIXED_PATHS: frozenset[str] = frozenset({"/healthz", "/readyz", "/metrics"})


def configure_telemetry(
    service_name: str = "triageledger-api",
    otlp_endpoint: str = "",
) -> TracerProvider:
    """Configure or reuse the process-wide OpenTelemetry TracerProvider."""
    existing = trace.get_tracer_provider()
    if isinstance(existing, TracerProvider):
        provider = existing
    else:
        resource = Resource.create({"service.name": service_name})
        provider = TracerProvider(resource=resource)
        trace.set_tracer_provider(provider)

    cleaned_endpoint = otlp_endpoint.strip()
    if cleaned_endpoint and cleaned_endpoint not in _CONFIGURED_OTLP_ENDPOINTS:
        exporter = OTLPSpanExporter(endpoint=cleaned_endpoint)
        provider.add_span_processor(BatchSpanProcessor(exporter))
        _CONFIGURED_OTLP_ENDPOINTS.add(cleaned_endpoint)

    return provider


def add_span_processor(processor: SpanProcessor) -> TracerProvider:
    """Attach an additional SpanProcessor (e.g., InMemorySpanExporter) to the active provider."""
    provider = configure_telemetry()
    provider.add_span_processor(processor)
    return provider


def get_tracer(name: str = "triageledger") -> trace.Tracer:
    """Return an OpenTelemetry tracer scoped to a component name."""
    return trace.get_tracer(name)


def format_traceparent(span: Span) -> str:
    """Format an active span context as a W3C traceparent header value."""
    ctx = span.get_span_context()
    if not ctx.is_valid:
        return ""
    trace_hex = format_trace_id(ctx.trace_id)
    span_hex = format_span_id(ctx.span_id)
    return f"00-{trace_hex}-{span_hex}-{int(ctx.trace_flags):02x}"


@contextmanager
def start_stage_span(
    stage: str,
    attributes: dict[str, Any] | None = None,
) -> Iterator[Span]:
    """Start an internal pipeline span (`ledger_hold`, `risk_scoring`, `langgraph_triage`, etc.)."""
    tracer = get_tracer("triageledger.pipeline")
    with tracer.start_as_current_span(f"pipeline.{stage}", kind=SpanKind.INTERNAL) as span:
        if attributes:
            for key, value in attributes.items():
                if isinstance(value, (bool, str, int, float)):
                    span.set_attribute(key, value)
        yield span


class ObservabilityMiddleware(BaseHTTPMiddleware):
    """Propagate W3C traceparent headers and record low-cardinality Prometheus HTTP metrics."""

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        carrier = {k.lower(): v for k, v in request.headers.items()}
        parent_ctx = _PROPAGATOR.extract(carrier=carrier)
        tracer = get_tracer("triageledger.http")
        t0 = time.perf_counter()

        with tracer.start_as_current_span(
            f"HTTP {request.method}",
            context=parent_ctx,
            kind=SpanKind.SERVER,
        ) as span:
            try:
                response = await call_next(request)
            except Exception as exc:
                span.record_exception(exc)
                span.set_status(Status(StatusCode.ERROR, type(exc).__name__))
                route_obj = request.scope.get("route")
                route_path = getattr(route_obj, "path", None)
                safe_route = (
                    str(route_path)
                    if isinstance(route_path, str) and route_path
                    else (
                        request.url.path if request.url.path in _KNOWN_FIXED_PATHS else "unmatched"
                    )
                )
                elapsed = time.perf_counter() - t0
                HTTP_REQUESTS_TOTAL.labels(
                    method=request.method,
                    route=safe_route,
                    status_class="5xx",
                ).inc()
                HTTP_REQUEST_DURATION_SECONDS.labels(
                    method=request.method,
                    route=safe_route,
                ).observe(elapsed)
                raise

            elapsed = time.perf_counter() - t0
            route_obj = request.scope.get("route")
            route_path = getattr(route_obj, "path", None)
            safe_route = (
                str(route_path)
                if isinstance(route_path, str) and route_path
                else (request.url.path if request.url.path in _KNOWN_FIXED_PATHS else "unmatched")
            )
            status_class = f"{response.status_code // 100}xx"

            span.set_attribute("http.method", request.method)
            span.set_attribute("http.route", safe_route)
            span.set_attribute("http.status_code", response.status_code)
            if response.status_code >= 500:
                span.set_status(Status(StatusCode.ERROR))

            traceparent = format_traceparent(span)
            if traceparent:
                response.headers["traceparent"] = traceparent

            HTTP_REQUESTS_TOTAL.labels(
                method=request.method,
                route=safe_route,
                status_class=status_class,
            ).inc()
            HTTP_REQUEST_DURATION_SECONDS.labels(
                method=request.method,
                route=safe_route,
            ).observe(elapsed)
            return response
