"""Production HTTP security middlewares: rate limiting, CSP headers, body limits & demo guard."""

import hmac
import time
from collections import OrderedDict, deque

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp

_STRICT_WORKBENCH_CSP = (
    "default-src 'none'; "
    "font-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "script-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach hardened security headers and strict CSP on workbench/API routes."""

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if not request.url.path.startswith(("/docs", "/redoc")):
            response.headers["Content-Security-Policy"] = _STRICT_WORKBENCH_CSP
        return response


class RequestBodySizeLimitMiddleware(BaseHTTPMiddleware):
    """Reject oversized HTTP request payloads with 413 before JSON/form parsing."""

    def __init__(self, app: ASGIApp, *, max_bytes: int = 65_536) -> None:
        super().__init__(app)
        self.max_bytes = max_bytes

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        content_len = request.headers.get("content-length")
        if content_len is not None:
            try:
                if int(content_len) > self.max_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": f"Request body exceeds {self.max_bytes} byte limit."},
                    )
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={"detail": "Invalid Content-Length header."},
                )

        if request.method in {"POST", "PUT", "PATCH"}:
            body = await request.body()
            if len(body) > self.max_bytes:
                return JSONResponse(
                    status_code=413,
                    content={"detail": f"Request body exceeds {self.max_bytes} byte limit."},
                )

        return await call_next(request)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Bounded-memory sliding-window per-IP rate limiter for read and write endpoints."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        read_per_min: int = 120,
        write_per_min: int = 30,
        max_tracked_ips: int = 4096,
        trust_proxy_headers: bool = False,
    ) -> None:
        super().__init__(app)
        self.read_per_min = max(read_per_min, 1)
        self.write_per_min = max(write_per_min, 1)
        self.max_tracked_ips = max(max_tracked_ips, 64)
        self.trust_proxy_headers = trust_proxy_headers
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def _client_key(self, request: Request, is_write: bool) -> str:
        forwarded = request.headers.get("x-forwarded-for", "") if self.trust_proxy_headers else ""
        if forwarded:
            # Rightmost proxy-appended hop prevents spoofing via client-prepended XFF entries.
            ip = forwarded.split(",")[-1].strip() or "unknown"
        elif request.client is not None:
            ip = request.client.host
        else:
            ip = "unknown"
        bucket = "w" if is_write else "r"
        return f"{ip}:{bucket}"

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        if request.url.path == "/healthz":
            return await call_next(request)

        is_write = request.method in {"POST", "PUT", "PATCH", "DELETE"}
        limit = self.write_per_min if is_write else self.read_per_min
        key = self._client_key(request, is_write=is_write)
        now = time.monotonic()
        cutoff = now - 60.0

        dq = self._buckets.get(key)
        if dq is None:
            if len(self._buckets) >= self.max_tracked_ips:
                self._buckets.popitem(last=False)
            dq = deque()
            self._buckets[key] = dq
        else:
            self._buckets.move_to_end(key)

        while dq and dq[0] < cutoff:
            dq.popleft()

        if len(dq) >= limit:
            retry_after = max(1, int(round(60.0 - (now - dq[0]))))
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": str(retry_after)},
                content={
                    "detail": "Rate limit exceeded. Slow down requests to TriageLedger.",
                },
            )

        dq.append(now)
        return await call_next(request)


class PublicDemoGuardMiddleware(BaseHTTPMiddleware):
    """Restrict public sandbox deployments strictly to `/workbench`, `/docs`, and `/healthz`."""

    _ALLOWED_EXACT: frozenset[str] = frozenset(
        {"/", "/healthz", "/docs", "/redoc", "/openapi.json"}
    )

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        path = request.url.path
        if path in self._ALLOWED_EXACT or path.startswith("/workbench"):
            return await call_next(request)
        return JSONResponse(
            status_code=403,
            content={"detail": "Endpoint disabled in public sandbox demo mode."},
        )


class ApiKeyAuthMiddleware(BaseHTTPMiddleware):
    """Constant-time `X-API-Key` + optional RBAC (`analyst` / `mlro` / `admin`) guard."""

    _PROTECTED_PREFIXES: tuple[str, ...] = ("/v1/", "/metrics")
    _ANALYST_POST_PREFIXES: tuple[str, ...] = ("/v1/risk/score", "/v1/compliance/")
    _MLRO_POST_PREFIXES: tuple[str, ...] = ("/v1/holds/",)

    def __init__(
        self,
        app: ASGIApp,
        *,
        api_auth_token: str = "",
        role_tokens: dict[str, str] | None = None,
    ) -> None:
        super().__init__(app)
        self._role_tokens: dict[str, str] = {}
        if api_auth_token:
            self._role_tokens["admin"] = api_auth_token
        if role_tokens:
            for role, token in role_tokens.items():
                if token:
                    self._role_tokens[role.lower()] = token

    def _resolve_role(self, provided: str) -> str | None:
        if not provided:
            return None
        for role, expected in self._role_tokens.items():
            if hmac.compare_digest(provided, expected):
                return role
        return None

    def _is_authorized(self, role: str, method: str, path: str) -> bool:
        if role == "admin":
            return True
        if path == "/metrics":
            return False
        if method in {"GET", "HEAD", "OPTIONS"}:
            return True
        if any(path.startswith(p) for p in self._ANALYST_POST_PREFIXES):
            return role in {"analyst", "mlro"}
        if any(path.startswith(p) for p in self._MLRO_POST_PREFIXES):
            return role == "mlro"
        return False

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        path = request.url.path
        if any(path == p.rstrip("/") or path.startswith(p) for p in self._PROTECTED_PREFIXES):
            provided = request.headers.get("x-api-key", "")
            role = self._resolve_role(provided)
            if role is None:
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Missing or invalid X-API-Key."},
                )
            if not self._is_authorized(role, request.method, path):
                return JSONResponse(
                    status_code=403,
                    content={
                        "detail": (
                            f"RBAC denied: role '{role}' is not permitted for "
                            f"{request.method} {path}."
                        )
                    },
                )
            request.state.auth_role = role
        return await call_next(request)
