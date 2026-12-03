"""Unit & API tests for HTTP security headers, rate limiter, body limits, and demo guard."""

from fastapi.testclient import TestClient

from triageledger.config import Settings
from triageledger.main import create_app


def test_security_headers_and_strict_csp_on_workbench() -> None:
    """All responses must carry hardened security headers and strict CSP without innerHTML."""
    app = create_app(Settings())
    with TestClient(app) as client:
        resp = client.get("/workbench")
        assert resp.status_code == 200
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("x-frame-options") == "DENY"
        assert resp.headers.get("referrer-policy") == "no-referrer"
        assert resp.headers.get("cross-origin-opener-policy") == "same-origin"
        csp = resp.headers.get("content-security-policy", "")
        assert "default-src 'none'" in csp
        assert "frame-ancestors 'none'" in csp
        assert ".innerHTML" not in resp.text


def test_rate_limiter_enforces_429_with_retry_after() -> None:
    """Bursting past configured per-minute write quota must return 429 + Retry-After."""
    app = create_app(Settings(rate_limit_read_per_min=5, rate_limit_write_per_min=2))
    with TestClient(app) as client:
        # 2 allowed POST requests (valid & unknown id don't matter for limiter)
        r1 = client.post(
            "/workbench/cases/missing-1/decide",
            json={"decision": "APPROVE_RELEASE", "analyst_id": "tester"},
        )
        r2 = client.post(
            "/workbench/cases/missing-2/decide",
            json={"decision": "APPROVE_RELEASE", "analyst_id": "tester"},
        )
        r3 = client.post(
            "/workbench/cases/missing-3/decide",
            json={"decision": "APPROVE_RELEASE", "analyst_id": "tester"},
        )
        assert r1.status_code == 404
        assert r2.status_code == 404
        assert r3.status_code == 429
        assert int(r3.headers.get("retry-after", "0")) >= 1
        # /healthz remains exempt so load-balancer health checks never flap
        assert client.get("/healthz").status_code == 200


def test_request_body_size_limit_returns_413() -> None:
    """Oversized payloads exceeding max_request_body_bytes must be rejected with 413."""
    app = create_app(Settings(max_request_body_bytes=256))
    with TestClient(app) as client:
        oversized = "A" * 512
        resp = client.post(
            "/workbench/cases/wb-mule-01/decide",
            json={"decision": "APPROVE_RELEASE", "analyst_id": "tester", "notes": oversized},
        )
        assert resp.status_code == 413


def test_public_demo_mode_blocks_v1_and_metrics_while_allowing_workbench() -> None:
    """Public demo mode must lock /v1/* and /metrics with 403 and restrict CORS."""
    settings = Settings(
        public_demo_mode=True,
        cors_allow_origins="https://www.eraykulkizaga.com, https://eraykulkizaga.com",
    )
    app = create_app(settings)
    with TestClient(app) as client:
        assert client.get("/v1/audit/verify").status_code == 403
        assert client.post("/v1/transfers", json={}).status_code == 403
        assert client.get("/metrics").status_code == 403

        wb_resp = client.get(
            "/workbench/cases",
            headers={"Origin": "https://www.eraykulkizaga.com"},
        )
        assert wb_resp.status_code == 200
        assert wb_resp.headers.get("access-control-allow-origin") == "https://www.eraykulkizaga.com"

        evil_resp = client.get(
            "/workbench/cases",
            headers={"Origin": "https://evil.example"},
        )
        assert evil_resp.status_code == 200
        assert "access-control-allow-origin" not in evil_resp.headers


def test_rate_limiter_ignores_spoofed_xff_when_proxy_headers_untrusted() -> None:
    """Rotating fake X-Forwarded-For headers must not bypass rate limits by default."""
    app = create_app(
        Settings(
            rate_limit_read_per_min=10,
            rate_limit_write_per_min=2,
            trust_proxy_headers=False,
        )
    )
    with TestClient(app) as client:
        statuses = [
            client.post(
                f"/workbench/cases/missing-{i}/decide",
                headers={"X-Forwarded-For": f"198.51.100.{i}"},
                json={"decision": "APPROVE_RELEASE", "analyst_id": "spoof"},
            ).status_code
            for i in range(1, 4)
        ]
        assert statuses == [404, 404, 429]


def test_api_key_auth_middleware_protects_v1_and_metrics_when_configured() -> None:
    """When api_auth_token is configured, /v1/* and /metrics must require exact X-API-Key."""
    app = create_app(Settings(api_auth_token="super-secret-ops-token"))
    with TestClient(app) as client:
        assert client.get("/healthz").status_code == 200
        assert client.get("/metrics").status_code == 401
        assert client.get("/metrics", headers={"X-API-Key": "wrong"}).status_code == 401
        assert (
            client.get("/metrics", headers={"X-API-Key": "super-secret-ops-token"}).status_code
            == 200
        )
        assert client.get("/v1/audit/verify").status_code == 401
