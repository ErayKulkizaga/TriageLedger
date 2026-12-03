"""Production HTTP security middlewares: rate limiting, CSP headers, body limits & demo guard."""

import time
from collections import OrderedDict, deque

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp

_STRICT_WORKBENCH_CSP = (
    "default-src 'none'; "
    "font-src 'self'; "
    "style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; "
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
    ) -> None:
        super().__init__(app)
        self.read_per_min = max(read_per_min, 1)
        self.write_per_min = max(write_per_min, 1)
        self.max_tracked_ips = max(max_tracked_ips, 64)
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    @staticmethod
    def _client_key(request: Request, is_write: bool) -> str:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            ip = forwarded.split(",", 1)[0].strip()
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
