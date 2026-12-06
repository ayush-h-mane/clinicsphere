"""Strict Pydantic Settings for ClinicSphere API (Phase 1 Foundation)."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_env: Literal["development", "test", "staging", "production"] = "development"
    app_name: str = "ClinicSphere API"
    log_level: str = "INFO"

    # Database
    database_url: str = (
        "postgresql+asyncpg://clinicsphere_app:dev_app_change_me@127.0.0.1:5432/clinicsphere_dev"
    )
    migration_database_url: str = (
        "postgresql+asyncpg://clinicsphere_migrator:dev_migrator_change_me"
        "@127.0.0.1:5432/clinicsphere_dev"
    )
    db_pool_size: int = Field(default=10, ge=1, le=50)
    db_max_overflow: int = Field(default=10, ge=0, le=50)
    db_pool_timeout_seconds: int = Field(default=5, ge=1, le=30)
    db_slow_query_warn_ms: int = Field(default=100, ge=10)
    db_slow_query_error_ms: int = Field(default=500, ge=50)

    # CORS & Refresh Cookie (ADR-08)
    allowed_origins: str = "http://localhost:5173"
    refresh_cookie_name: str = "cs_refresh_token"
    refresh_cookie_secure: bool = False
    refresh_cookie_samesite: Literal["strict", "lax", "none"] = "strict"
    refresh_cookie_path: str = "/api/v1/auth"
    refresh_cookie_max_age_seconds: int = 604800

    # Strict server-owned password reset redirect URL (never trust client-supplied URLs!)
    password_reset_redirect_url: str = (
        "http://localhost:5173/auth/reset-callback"  # noqa: S105
    )

    # Supabase Auth Proxy (server-side ONLY — service_role NEVER sent to browser)
    supabase_url: str = "https://example.supabase.co"
    supabase_anon_key: str = "placeholder_anon_key"
    supabase_service_role_key: str = "placeholder_service_role_key"
    supabase_jwt_audience: str = "authenticated"
    supabase_jwks_cache_ttl_seconds: int = Field(default=900, ge=60, le=3600)

    # Server-signed Clinic Session Binding (Owner-modified ADR-03 version enforcement)
    # MUST be a unique >= 32-char secret in staging/production; NEVER sent to browser/Supabase.
    session_binding_secret: str = (
        "dev_only_local_session_binding_secret_change_me_32bytes"  # noqa: S105
    )
    session_binding_header: str = "X-Clinic-Session"

    # Trusted Proxy IP Chain (CLOSURE-F1 / INFRA-F1)
    trusted_proxy_ips: str = "127.0.0.1"
    trusted_client_ip_header: str = "X-Verified-Client-IP"

    # Shared Single-Container SQLite WAL Fixed-Window Rate Limiter (CLOSURE-F2..F4)
    rate_limit_enabled: bool = True
    rate_limit_db_path: str = "./.local_ratelimit.db"
    rate_limit_max_bytes: int = Field(default=32 * 1024 * 1024, ge=512 * 1024)
    rate_limit_warn_bytes: int = Field(default=16 * 1024 * 1024, ge=256 * 1024)
    rate_limit_critical_bytes: int = Field(default=24 * 1024 * 1024, ge=384 * 1024)
    rate_limit_max_active_buckets: int = Field(default=50_000, ge=10)
    rate_limit_busy_timeout_ms: int = Field(default=250, ge=10, le=2000)
    rate_limit_worker_count: int = Field(default=2, ge=1, le=32)

    @property
    def allowed_origins_list(self) -> list[str]:
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]

    @property
    def trusted_proxy_ip_set(self) -> frozenset[str]:
        return frozenset(ip.strip() for ip in self.trusted_proxy_ips.split(",") if ip.strip())

    @field_validator("trusted_proxy_ips")
    @classmethod
    def forbid_wildcard_proxy_trust(cls, v: str) -> str:
        if "*" in v:
            raise ValueError("Wildcard '*' is strictly forbidden in TRUSTED_PROXY_IPS.")
        return v

    @model_validator(mode="after")
    def enforce_production_security_invariants(self) -> Settings:
        if self.app_env in {"staging", "production"}:
            if not self.refresh_cookie_secure:
                raise ValueError("REFRESH_COOKIE_SECURE must be True in staging/production.")
            if self.refresh_cookie_samesite != "strict":
                raise ValueError("REFRESH_COOKIE_SAMESITE must be 'strict' in staging/production.")
            if not self.password_reset_redirect_url.startswith("https://"):
                raise ValueError("PASSWORD_RESET_REDIRECT_URL must use https:// in staging/prod.")
            if (
                len(self.session_binding_secret) < 32
                or "change_me" in self.session_binding_secret.lower()
            ):
                raise ValueError(
                    "SESSION_BINDING_SECRET must be >= 32 chars and non-default in staging/prod."
                )
        if self.rate_limit_warn_bytes >= self.rate_limit_critical_bytes:
            raise ValueError("RATE_LIMIT_WARN_BYTES must be < RATE_LIMIT_CRITICAL_BYTES.")
        if self.rate_limit_critical_bytes >= self.rate_limit_max_bytes:
            raise ValueError("RATE_LIMIT_CRITICAL_BYTES must be < RATE_LIMIT_MAX_BYTES.")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
