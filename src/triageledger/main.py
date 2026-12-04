"""FastAPI application entrypoint and health/readiness endpoints."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse

from triageledger import __version__
from triageledger.compliance.router import router as compliance_router
from triageledger.config import Settings, get_settings
from triageledger.db import check_db_readiness, create_ro_engine, create_rw_engine
from triageledger.ledger.router import router as ledger_router
from triageledger.observability import (
    ObservabilityMiddleware,
    configure_telemetry,
    render_prometheus_metrics,
)
from triageledger.rag.router import router as rag_router
from triageledger.risk.router import router as risk_router
from triageledger.security import (
    ApiKeyAuthMiddleware,
    PublicDemoGuardMiddleware,
    RateLimitMiddleware,
    RequestBodySizeLimitMiddleware,
    SecurityHeadersMiddleware,
)
from triageledger.workbench.router import router as workbench_router


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build and configure the FastAPI application instance."""
    resolved_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = resolved_settings
        app.state.rw_engine = create_rw_engine(resolved_settings.database_url)
        app.state.ro_engine = create_ro_engine(resolved_settings.agent_ro_database_url)
        try:
            yield
        finally:
            await app.state.rw_engine.dispose()
            await app.state.ro_engine.dispose()

    app = FastAPI(
        title="TriageLedger API",
        version=__version__,
        description=(
            "Immutable double-entry ledger, point-in-time fraud/AML scoring, "
            "and read-only LangGraph + MCP case investigation copilot."
        ),
        lifespan=lifespan,
    )
    configure_telemetry(
        service_name=resolved_settings.otel_service_name,
        otlp_endpoint=resolved_settings.otel_exporter_otlp_endpoint,
    )
    app.add_middleware(ObservabilityMiddleware)
    if resolved_settings.public_demo_mode:
        app.add_middleware(PublicDemoGuardMiddleware)
    if resolved_settings.api_auth_token:
        app.add_middleware(
            ApiKeyAuthMiddleware,
            api_auth_token=resolved_settings.api_auth_token,
        )
    app.add_middleware(
        RateLimitMiddleware,
        read_per_min=resolved_settings.rate_limit_read_per_min,
        write_per_min=resolved_settings.rate_limit_write_per_min,
        trust_proxy_headers=resolved_settings.trust_proxy_headers,
    )
    app.add_middleware(
        RequestBodySizeLimitMiddleware,
        max_bytes=resolved_settings.max_request_body_bytes,
    )
    if resolved_settings.cors_origins_list:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=resolved_settings.cors_origins_list,
            allow_credentials=False,
            allow_methods=["GET", "POST"],
            allow_headers=["Content-Type"],
        )
    app.add_middleware(SecurityHeadersMiddleware)

    @app.get("/", include_in_schema=False)
    async def root_redirect() -> RedirectResponse:
        return RedirectResponse(url="/workbench", status_code=307)

    @app.get("/healthz", tags=["system"])
    async def healthz() -> dict[str, str]:
        return {
            "status": "ok",
            "service": "triageledger",
            "version": __version__,
            "llm_provider": resolved_settings.llm_provider,
        }

    @app.get("/readyz", tags=["system"])
    async def readyz(request: Request) -> JSONResponse:
        try:
            _, pgvector_enabled = await check_db_readiness(request.app.state.rw_engine)
        except Exception as exc:
            return JSONResponse(
                status_code=503,
                content={
                    "status": "unavailable",
                    "database": "error",
                    "pgvector": False,
                    "detail": type(exc).__name__,
                },
            )
        return JSONResponse(
            status_code=200,
            content={
                "status": "ready",
                "database": "ok",
                "pgvector": pgvector_enabled,
            },
        )

    @app.get("/metrics", tags=["system"])
    async def metrics() -> Response:
        payload, content_type = render_prometheus_metrics()
        return Response(content=payload, media_type=content_type)

    app.include_router(ledger_router)
    app.include_router(compliance_router)
    app.include_router(risk_router)
    app.include_router(rag_router)
    app.include_router(workbench_router)
    return app


app = create_app()
