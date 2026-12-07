"""FastAPI Application Factory for ClinicSphere Phase 1 Foundation."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import Settings, get_settings
from app.core.db.session import check_database_readiness, get_session_factory
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging, get_logger
from app.core.middleware import SecurityHeadersAndRateLimitMiddleware
from app.core.ratelimit.backend import RateLimiterBackend
from app.core.ratelimit.sqlite_wal import SQLiteWALRateLimiter
from app.core.security.jwks import JWKSJwtVerifier
from app.core.security.session_binding import SessionBindingManager
from app.core.security.supabase_auth import HttpxSupabaseAuthClient, SupabaseAuthClient
from app.modules.auth.repository import AuthRepository, SqlAlchemyAuthRepository
from app.modules.auth.router import router as auth_router
from app.modules.auth.service import AuthService
from app.modules.health.router import router as health_router
from app.modules.tenants.repository import SqlAlchemyTenantRepository, TenantRepository
from app.modules.tenants.router import router as tenants_router
from app.modules.tenants.service import TenantService

logger = get_logger(__name__)


def create_app(
    *,
    settings: Settings | None = None,
    rate_limiter: RateLimiterBackend | None = None,
    jwt_verifier: JWKSJwtVerifier | None = None,
    session_binding_manager: SessionBindingManager | None = None,
    auth_client: SupabaseAuthClient | None = None,
    auth_repository: AuthRepository | None = None,
    tenant_repository: TenantRepository | None = None,
    db_readiness_check: Callable[[], Awaitable[bool]] | None = None,
    enable_maintenance_loop: bool = True,
) -> FastAPI:
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)

    limiter: RateLimiterBackend = rate_limiter or SQLiteWALRateLimiter(
        db_path=cfg.rate_limit_db_path,
        max_bytes=cfg.rate_limit_max_bytes,
        warn_bytes=cfg.rate_limit_warn_bytes,
        critical_bytes=cfg.rate_limit_critical_bytes,
        max_active_buckets=cfg.rate_limit_max_active_buckets,
        busy_timeout_ms=cfg.rate_limit_busy_timeout_ms,
        worker_count=cfg.rate_limit_worker_count,
    )
    verifier = jwt_verifier or JWKSJwtVerifier(settings=cfg)
    binding_manager = session_binding_manager or SessionBindingManager(
        secret=cfg.session_binding_secret
    )
    gotrue_client = auth_client or HttpxSupabaseAuthClient(settings=cfg)
    repo = auth_repository or SqlAlchemyAuthRepository(get_session_factory())
    t_repo = tenant_repository or SqlAlchemyTenantRepository(get_session_factory())
    auth_service = AuthService(
        settings=cfg,
        auth_client=gotrue_client,
        jwt_verifier=verifier,
        session_binding_manager=binding_manager,
        repository=repo,
        rate_limiter=limiter,
    )
    tenant_service = TenantService(repository=t_repo)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        task: asyncio.Task[None] | None = None
        if enable_maintenance_loop and cfg.rate_limit_enabled:

            async def _maintenance_loop() -> None:
                while True:
                    await asyncio.sleep(60)
                    try:
                        limiter.run_maintenance()
                        if getattr(limiter, "degraded_mode", False):
                            limiter.probe_health()
                    except Exception:
                        logger.error("rate_limiter_maintenance_loop_error")

            task = asyncio.create_task(_maintenance_loop())
        try:
            yield
        finally:
            if task is not None:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task

    app = FastAPI(
        title=cfg.app_name,
        version="0.1.0-phase1",
        docs_url="/docs" if cfg.app_env == "development" else None,
        redoc_url=None,
        openapi_url="/openapi.json" if cfg.app_env == "development" else None,
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.rate_limiter = limiter
    app.state.jwt_verifier = verifier
    app.state.session_binding_manager = binding_manager
    app.state.auth_client = gotrue_client
    app.state.auth_repository = repo
    app.state.auth_service = auth_service
    app.state.tenant_repository = t_repo
    app.state.tenant_service = tenant_service
    app.state.db_readiness_check = db_readiness_check or check_database_readiness

    # Middleware order: outer CORS wraps inner security/rate-limit middleware so 429/503/401
    # responses still carry proper CORS headers for allowed origins.
    app.add_middleware(
        SecurityHeadersAndRateLimitMiddleware,
        settings=cfg,
        rate_limiter=limiter,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.allowed_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-Request-Id",
            cfg.session_binding_header,
        ],
        expose_headers=[
            "X-Request-Id",
            "X-RateLimit-Limit",
            "X-RateLimit-Remaining",
            "X-RateLimit-Reset",
            "Retry-After",
        ],
    )

    register_exception_handlers(app)
    app.include_router(health_router)
    app.include_router(auth_router)
    app.include_router(tenants_router)

    return app


_default_app: FastAPI | None = None


def __getattr__(name: str) -> FastAPI:
    """Lazily construct the ASGI `app` on Uvicorn import so test imports avoid side effects."""
    global _default_app
    if name == "app":
        if _default_app is None:
            _default_app = create_app(enable_maintenance_loop=True)
        return _default_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
