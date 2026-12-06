"""Swappable RateLimiterBackend contract & route-class policies (CLOSURE-F2..F4)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import StrEnum


class RouteCategory(StrEnum):
    """Explicit failure & capacity-exhaustion route split (CLOSURE-F3 / CLOSURE-F4)."""

    # MANDATORY FAIL-CLOSED (503) on store failure or capacity exhaustion:
    AUTH = "auth"
    PUBLIC = "public"
    EXPENSIVE = "expensive"
    # ELIGIBLE for bounded clinic overflow (capacity) or degraded per-worker fallback (store error):
    ESSENTIAL_OPD = "essential_opd"
    # Unthrottled infrastructure liveness/readiness:
    HEALTH = "health"


@dataclass(frozen=True, slots=True)
class WindowRule:
    """Single fixed-window rate-limit rule."""

    limit: int
    window_seconds: int


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    allowed: bool
    status_code: int  # 200 if allowed; 429 rate-limited; 503 fail-closed
    limit: int
    remaining: int
    reset_epoch: int
    retry_after: int
    mode: str  # "shared-wal" | "capacity-protected" | "degraded-fallback" | "fail-closed"
    reason: str = ""


class RateLimiterBackend(ABC):
    """Swappable backend interface (MVP: single-container SQLite WAL; future: Redis/Valkey)."""

    @abstractmethod
    def check_and_increment(
        self,
        *,
        bucket_key: str,
        rules: tuple[WindowRule, ...],
        category: RouteCategory,
        clinic_overflow_key: str | None = None,
    ) -> RateLimitDecision:
        """Atomically evaluate fixed-window rules and return enforcement decision."""

    @abstractmethod
    def run_maintenance(self) -> dict[str, int | bool]:
        """Delete expired buckets and execute monitored WAL checkpoint."""

    @abstractmethod
    def probe_health(self) -> bool:
        """Probe counter store health for automatic recovery from degraded mode."""


# Canonical starting rate-limit policies (CS-OPT-001 Sec. 6 & PATCH-F2)
AUTH_LOGIN_RULES: tuple[WindowRule, ...] = (
    WindowRule(limit=2, window_seconds=10),  # Dual short fixed window bounds 2x boundary burst!
    WindowRule(limit=5, window_seconds=60),
)
AUTH_LOGIN_IP_RULES: tuple[WindowRule, ...] = (WindowRule(limit=20, window_seconds=60),)
AUTH_FORGOT_RULES: tuple[WindowRule, ...] = (
    WindowRule(limit=2, window_seconds=60),
    WindowRule(limit=3, window_seconds=900),
)
AUTH_MFA_RULES: tuple[WindowRule, ...] = (
    WindowRule(limit=2, window_seconds=10),
    WindowRule(limit=5, window_seconds=60),
)
AUTH_MFA_IP_RULES: tuple[WindowRule, ...] = (WindowRule(limit=20, window_seconds=60),)
AUTH_REFRESH_RULES: tuple[WindowRule, ...] = (WindowRule(limit=10, window_seconds=300),)
PUBLIC_INTAKE_RULES: tuple[WindowRule, ...] = (WindowRule(limit=3, window_seconds=3600),)
EXPENSIVE_SEARCH_RULES: tuple[WindowRule, ...] = (WindowRule(limit=30, window_seconds=60),)
ESSENTIAL_OPD_USER_RULES: tuple[WindowRule, ...] = (WindowRule(limit=60, window_seconds=60),)
ESSENTIAL_OPD_CLINIC_RULES: tuple[WindowRule, ...] = (WindowRule(limit=300, window_seconds=60),)
