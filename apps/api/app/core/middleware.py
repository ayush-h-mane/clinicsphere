"""Core HTTP security middleware: X-Request-Id, Cache-Control, Trusted Proxy IP & Rate Limiting."""

from __future__ import annotations

import ipaddress
import uuid

import structlog
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from app.core.config import Settings
from app.core.errors import build_problem_response
from app.core.ratelimit.backend import (
    AUTH_FORGOT_RULES,
    AUTH_LOGIN_IP_RULES,
    AUTH_MFA_IP_RULES,
    AUTH_REFRESH_RULES,
    ESSENTIAL_OPD_USER_RULES,
    PUBLIC_INTAKE_RULES,
    RateLimiterBackend,
    RouteCategory,
    WindowRule,
)


def extract_trusted_client_ip(request: Request, settings: Settings) -> str:
    """Resolve client IP strictly from Caddy's overwritten header ONLY if peer is trusted.

    CLOSURE-F1 / INFRA-F1:
    - If TCP peer IP is NOT in `settings.trusted_proxy_ip_set`, IGNORE all forwarding headers
      (`X-Verified-Client-IP`, `CF-Connecting-IP`, `X-Forwarded-For`, `X-Real-IP`) and return
      the direct TCP peer IP.
    - Never trust wildcard `*` or raw `CF-Connecting-IP` directly in FastAPI.
    """
    peer_ip = request.client.host if request.client else "unknown"
    if peer_ip in settings.trusted_proxy_ip_set:
        candidate = request.headers.get(settings.trusted_client_ip_header, "").strip()
        if candidate:
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                return peer_ip
    return peer_ip


def classify_route_rate_limit(
    method: str, path: str
) -> tuple[RouteCategory, tuple[WindowRule, ...], str]:
    if path.startswith("/health/"):
        return RouteCategory.HEALTH, (), "health"
    if path == "/api/v1/auth/login" and method == "POST":
        return RouteCategory.AUTH, AUTH_LOGIN_IP_RULES, "auth_login_ip"
    if path in {"/api/v1/auth/password/forgot", "/api/v1/auth/password/reset"} and method == "POST":
        return RouteCategory.AUTH, AUTH_FORGOT_RULES, "auth_forgot_ip"
    if path.startswith("/api/v1/auth/mfa/") and method in {"POST", "DELETE"}:
        return RouteCategory.AUTH, AUTH_MFA_IP_RULES, "auth_mfa_ip"
    if path == "/api/v1/auth/refresh" and method == "POST":
        return RouteCategory.AUTH, AUTH_REFRESH_RULES, "auth_refresh_ip"
    if path.startswith("/api/v1/public/"):
        return RouteCategory.PUBLIC, PUBLIC_INTAKE_RULES, "public_ip"
    return RouteCategory.ESSENTIAL_OPD, ESSENTIAL_OPD_USER_RULES, "api_ip"


class SecurityHeadersAndRateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, *, settings: Settings, rate_limiter: RateLimiterBackend) -> None:
        super().__init__(app)
        self.settings = settings
        self.rate_limiter = rate_limiter

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        incoming_req_id = request.headers.get("X-Request-Id", "").strip()
        try:
            request_id = str(uuid.UUID(incoming_req_id)) if incoming_req_id else str(uuid.uuid4())
        except ValueError:
            request_id = str(uuid.uuid4())

        client_ip = extract_trusted_client_ip(request, self.settings)
        request.state.request_id = request_id
        request.state.client_ip = client_ip

        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(
            request_id=request_id,
            method=request.method,
            path=request.url.path,
        )

        rl_headers: dict[str, str] = {}
        if self.settings.rate_limit_enabled:
            category, rules, group = classify_route_rate_limit(request.method, request.url.path)
            if category != RouteCategory.HEALTH and rules:
                decision = self.rate_limiter.check_and_increment(
                    bucket_key=f"ip:{client_ip}:{group}",
                    rules=rules,
                    category=category,
                )
                rl_headers = {
                    "X-RateLimit-Limit": str(decision.limit),
                    "X-RateLimit-Remaining": str(decision.remaining),
                    "X-RateLimit-Reset": str(decision.reset_epoch),
                }
                if decision.mode == "degraded-fallback":
                    rl_headers["X-RateLimit-Mode"] = "degraded-fallback"

                if not decision.allowed:
                    rl_headers["Retry-After"] = str(decision.retry_after)
                    if decision.status_code == 503:
                        return build_problem_response(
                            request=request,
                            status_code=503,
                            code="RATE_LIMITER_UNAVAILABLE",
                            title="Service temporarily unavailable",
                            detail=(
                                "Security rate-limit protection is temporarily unavailable."
                                " Retry shortly."
                            ),
                            headers=rl_headers,
                        )
                    return build_problem_response(
                        request=request,
                        status_code=429,
                        code="RATE_LIMITED",
                        title="Too many requests",
                        detail="Rate limit exceeded. Wait for Retry-After seconds before retrying.",
                        headers=rl_headers,
                    )

        response = await call_next(request)
        response.headers["X-Request-Id"] = request_id
        response.headers["Cache-Control"] = "no-store, private"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        for k, v in rl_headers.items():
            response.headers[k] = v
        return response
