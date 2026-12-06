"""Hardened single-container 32 MB tmpfs SQLite WAL Fixed-Window Rate Limiter.

Implements CLOSURE-F2, CLOSURE-F3, CLOSURE-F4, INFRA-F5, and PATCH-F2:
- Strictly FIXED-WINDOW (`window_start = (now_sec // window_sec) * window_sec`), NEVER mislabeled
  as sliding-window! Supports dual nested fixed windows (e.g., 2/10s + 5/60s on Auth).
- Exact `Retry-After = max(1, (window_start + window_sec) - now_sec)`.
- Single genuinely shared SQLite WAL file across 2-4 Uvicorn workers inside ONE container.
- Monitored `PRAGMA wal_checkpoint(TRUNCATE)` inspecting `(busy, log, checkpointed)`.
- Storage watchdog tracking `.db + -wal + -shm` against WARN (16 MB) & CRITICAL (24 MB) thresholds
  below the 32 MB tmpfs cap (preserving 8 MB reserved headroom).
- ZERO silent eviction of unexpired active counters! At capacity (>= 50,000 active buckets or
  >= 24 MB), enters `CAPACITY_PROTECTED`: active counters stay enforced, new Auth/Public/Expensive
  keys fail closed (503/429), and new essential clinical OPD keys use bounded clinic overflow keys.
- Explicit DEGRADED NON-AUTHORITATIVE per-worker fallback strictly for essential clinical OPD
  routes on SQLite errors (Auth/Public/Expensive ALWAYS fail closed 503), with 3-probe recovery.
"""

from __future__ import annotations

import math
import os
import sqlite3
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from app.core.logging import get_logger
from app.core.ratelimit.backend import (
    RateLimitDecision,
    RateLimiterBackend,
    RouteCategory,
    WindowRule,
)

logger = get_logger(__name__)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS rl_buckets (
    bucket_key TEXT NOT NULL,
    window_start INTEGER NOT NULL,
    count INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (bucket_key, window_start)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_rl_buckets_expires ON rl_buckets (expires_at);
"""


@dataclass(slots=True)
class CheckpointStats:
    busy: int
    log_frames: int
    checkpointed_frames: int


@dataclass(slots=True)
class StorageStats:
    db_bytes: int
    wal_bytes: int
    shm_bytes: int

    @property
    def total_bytes(self) -> int:
        return self.db_bytes + self.wal_bytes + self.shm_bytes


class SQLiteWALRateLimiter(RateLimiterBackend):
    """Fixed-window shared SQLite WAL rate limiter for a single multi-worker container."""

    def __init__(
        self,
        *,
        db_path: str,
        max_bytes: int = 32 * 1024 * 1024,
        warn_bytes: int = 16 * 1024 * 1024,
        critical_bytes: int = 24 * 1024 * 1024,
        wal_warn_bytes: int = 6 * 1024 * 1024,
        wal_critical_bytes: int = 12 * 1024 * 1024,
        max_active_buckets: int = 50_000,
        busy_timeout_ms: int = 250,
        worker_count: int = 2,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.db_path = db_path
        self.max_bytes = max_bytes
        self.warn_bytes = warn_bytes
        self.critical_bytes = critical_bytes
        self.wal_warn_bytes = wal_warn_bytes
        self.wal_critical_bytes = wal_critical_bytes
        self.max_active_buckets = max_active_buckets
        self.busy_timeout_ms = busy_timeout_ms
        self.worker_count = max(1, worker_count)
        self._clock = clock or time.time

        self._lock = threading.Lock()
        self.capacity_protected: bool = False
        self.degraded_mode: bool = False
        self.consecutive_busy_checkpoints: int = 0
        self.consecutive_clean_probes: int = 0
        self.wal_checkpoint_busy_total: int = 0
        self._degraded_local_counts: dict[tuple[str, int], int] = {}

        # Optional test hook for deterministic SQLITE_BUSY / SQLITE_FULL fault injection
        self._injected_error: Exception | None = None

        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.db_path,
            timeout=self.busy_timeout_ms / 1000.0,
            isolation_level=None,  # Explicit BEGIN IMMEDIATE transactions
            check_same_thread=False,
        )
        conn.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms}")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = OFF")
        conn.execute("PRAGMA temp_store = MEMORY")
        conn.execute("PRAGMA wal_autocheckpoint = 250")
        return conn

    def _init_db(self) -> None:
        parent = os.path.dirname(os.path.abspath(self.db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        conn = self._connect()
        try:
            conn.executescript(_SCHEMA_SQL)
        finally:
            conn.close()

    def get_storage_stats(self) -> StorageStats:
        def _size(path: str) -> int:
            try:
                return os.path.getsize(path)
            except OSError:
                return 0

        return StorageStats(
            db_bytes=_size(self.db_path),
            wal_bytes=_size(f"{self.db_path}-wal"),
            shm_bytes=_size(f"{self.db_path}-shm"),
        )

    def _check_storage_thresholds(self) -> StorageStats:
        stats = self.get_storage_stats()
        if stats.total_bytes >= self.critical_bytes or stats.wal_bytes >= self.wal_critical_bytes:
            self.capacity_protected = True
            logger.error(
                "rate_limiter_storage_critical",
                total_bytes=stats.total_bytes,
                wal_bytes=stats.wal_bytes,
                critical_bytes=self.critical_bytes,
            )
        elif stats.total_bytes >= self.warn_bytes or stats.wal_bytes >= self.wal_warn_bytes:
            logger.warning(
                "rate_limiter_storage_warning",
                total_bytes=stats.total_bytes,
                wal_bytes=stats.wal_bytes,
                warn_bytes=self.warn_bytes,
            )
        return stats

    def _degraded_decision(
        self,
        *,
        bucket_key: str,
        rules: tuple[WindowRule, ...],
        category: RouteCategory,
        now_sec: int,
        reason: str,
    ) -> RateLimitDecision:
        if not self.degraded_mode:
            self.degraded_mode = True
            self.consecutive_clean_probes = 0
            logger.error("rate_limiter_degraded_mode_entered", reason=reason)

        # CLOSURE-F4: Auth, Public, and Expensive routes MUST ALWAYS FAIL CLOSED (503)
        if category in {RouteCategory.AUTH, RouteCategory.PUBLIC, RouteCategory.EXPENSIVE}:
            return RateLimitDecision(
                allowed=False,
                status_code=503,
                limit=rules[0].limit,
                remaining=0,
                reset_epoch=now_sec + 5,
                retry_after=5,
                mode="fail-closed",
                reason=f"rate_limiter_unavailable:{reason}",
            )

        # Essential clinical OPD ONLY: non-authoritative per-worker fixed-window circuit breaker
        # Explicitly NOT strict clinic-wide enforcement due to uneven routing across workers!
        tightest: RateLimitDecision | None = None
        for rule in rules:
            local_limit = max(1, math.ceil(rule.limit / self.worker_count))
            ws = (now_sec // rule.window_seconds) * rule.window_seconds
            reset_at = ws + rule.window_seconds
            retry_after = max(1, reset_at - now_sec)
            k = (f"{bucket_key}:{rule.window_seconds}", ws)
            with self._lock:
                # Prune expired local keys opportunistically
                if len(self._degraded_local_counts) > 5000:
                    self._degraded_local_counts = {
                        lk: v
                        for lk, v in self._degraded_local_counts.items()
                        if lk[1] + rule.window_seconds > now_sec
                    }
                count = self._degraded_local_counts.get(k, 0) + 1
                self._degraded_local_counts[k] = count

            if count > local_limit:
                return RateLimitDecision(
                    allowed=False,
                    status_code=429,
                    limit=local_limit,
                    remaining=0,
                    reset_epoch=reset_at,
                    retry_after=retry_after,
                    mode="degraded-fallback",
                    reason="degraded_per_worker_limit_exceeded",
                )
            candidate = RateLimitDecision(
                allowed=True,
                status_code=200,
                limit=local_limit,
                remaining=max(0, local_limit - count),
                reset_epoch=reset_at,
                retry_after=0,
                mode="degraded-fallback",
            )
            if tightest is None or candidate.remaining < tightest.remaining:
                tightest = candidate

        assert tightest is not None
        return tightest

    def check_and_increment(
        self,
        *,
        bucket_key: str,
        rules: tuple[WindowRule, ...],
        category: RouteCategory,
        clinic_overflow_key: str | None = None,
    ) -> RateLimitDecision:
        now_sec = int(self._clock())
        if category == RouteCategory.HEALTH:
            return RateLimitDecision(
                allowed=True,
                status_code=200,
                limit=0,
                remaining=0,
                reset_epoch=now_sec,
                retry_after=0,
                mode="shared-wal",
            )

        if self.degraded_mode:
            return self._degraded_decision(
                bucket_key=bucket_key,
                rules=rules,
                category=category,
                now_sec=now_sec,
                reason="store_in_degraded_mode",
            )

        try:
            if self._injected_error is not None:
                raise self._injected_error

            stats = self._check_storage_thresholds()
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    # Check whether active unexpired keys hit capacity (CLOSURE-F3: ZERO silent
                    # eviction of unexpired active enforcement counters!)
                    active_count = int(
                        conn.execute(
                            "SELECT COUNT(*) FROM rl_buckets WHERE expires_at > ?", (now_sec,)
                        ).fetchone()[0]
                    )

                    if active_count >= self.max_active_buckets or (
                        stats.total_bytes >= self.critical_bytes
                    ):
                        # First purge strictly EXPIRED rows only
                        conn.execute("DELETE FROM rl_buckets WHERE expires_at <= ?", (now_sec,))
                        active_count = int(
                            conn.execute(
                                "SELECT COUNT(*) FROM rl_buckets WHERE expires_at > ?", (now_sec,)
                            ).fetchone()[0]
                        )
                        if active_count >= self.max_active_buckets or (
                            stats.total_bytes >= self.critical_bytes
                        ):
                            self.capacity_protected = True
                            logger.error(
                                "ip_spray_capacity_exhausted",
                                active_buckets=active_count,
                                max_active_buckets=self.max_active_buckets,
                                total_bytes=stats.total_bytes,
                            )

                    effective_key = bucket_key
                    mode = "shared-wal"

                    if self.capacity_protected:
                        # Determine whether this key ALREADY has an active unexpired bucket
                        primary_rule = rules[0]
                        p_ws = (
                            now_sec // primary_rule.window_seconds
                        ) * primary_rule.window_seconds
                        p_key = f"{bucket_key}:{primary_rule.window_seconds}"
                        existing = conn.execute(
                            "SELECT 1 FROM rl_buckets WHERE bucket_key = ? AND window_start = ? "
                            "AND expires_at > ?",
                            (p_key, p_ws, now_sec),
                        ).fetchone()

                        if existing is None:
                            # NEW key during capacity exhaustion (CLOSURE-F3):
                            # Preserve ALL active buckets; reject new Auth/Public/Expensive keys!
                            if category in {RouteCategory.AUTH, RouteCategory.PUBLIC}:
                                conn.execute("ROLLBACK")
                                return RateLimitDecision(
                                    allowed=False,
                                    status_code=503,
                                    limit=primary_rule.limit,
                                    remaining=0,
                                    reset_epoch=now_sec + 10,
                                    retry_after=10,
                                    mode="capacity-protected",
                                    reason="capacity_exhausted_auth_protected",
                                )
                            if category == RouteCategory.EXPENSIVE:
                                conn.execute("ROLLBACK")
                                return RateLimitDecision(
                                    allowed=False,
                                    status_code=429,
                                    limit=primary_rule.limit,
                                    remaining=0,
                                    reset_epoch=now_sec + 10,
                                    retry_after=10,
                                    mode="capacity-protected",
                                    reason="capacity_exhausted_expensive_rejected",
                                )
                            # Essential clinical OPD uses bounded pre-allocated per-clinic overflow
                            effective_key = clinic_overflow_key or "overflow:clinic:global"
                            mode = "capacity-protected"

                    # Evaluate ALL configured fixed-window rules (supports dual short+long Auth!)
                    results: list[tuple[WindowRule, int, int, int]] = []
                    for rule in rules:
                        ws = (now_sec // rule.window_seconds) * rule.window_seconds
                        reset_at = ws + rule.window_seconds
                        scoped_key = f"{effective_key}:{rule.window_seconds}"
                        row = conn.execute(
                            """
                            INSERT INTO rl_buckets (bucket_key, window_start, count, expires_at)
                            VALUES (?, ?, 1, ?)
                            ON CONFLICT (bucket_key, window_start)
                            DO UPDATE SET count = rl_buckets.count + 1
                            RETURNING count
                            """,
                            (scoped_key, ws, reset_at),
                        ).fetchone()
                        count = int(row[0])
                        results.append((rule, count, reset_at, max(1, reset_at - now_sec)))

                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.close()

            # Check if ANY rule breached (pick the longest Retry-After among breached windows)
            breached = [r for r in results if r[1] > r[0].limit]
            if breached:
                worst = max(breached, key=lambda r: r[3])
                return RateLimitDecision(
                    allowed=False,
                    status_code=429,
                    limit=worst[0].limit,
                    remaining=0,
                    reset_epoch=worst[2],
                    retry_after=worst[3],
                    mode=mode,
                    reason="fixed_window_limit_exceeded",
                )

            tightest = min(results, key=lambda r: r[0].limit - r[1])
            return RateLimitDecision(
                allowed=True,
                status_code=200,
                limit=tightest[0].limit,
                remaining=max(0, tightest[0].limit - tightest[1]),
                reset_epoch=tightest[2],
                retry_after=0,
                mode=mode,
            )

        except (sqlite3.OperationalError, sqlite3.DatabaseError, OSError) as exc:
            err_text = str(exc).lower()
            reason = "sqlite_storage_error"
            if "full" in err_text:
                reason = "sqlite_full"
            elif "locked" in err_text or "busy" in err_text:
                reason = "sqlite_busy"
            elif "corrupt" in err_text or "malformed" in err_text:
                reason = "sqlite_corrupt"
            logger.error("rate_limiter_sqlite_error", reason=reason)
            return self._degraded_decision(
                bucket_key=bucket_key,
                rules=rules,
                category=category,
                now_sec=now_sec,
                reason=reason,
            )

    def run_maintenance(self) -> dict[str, int | bool]:
        """Delete strictly EXPIRED rows, run monitored WAL checkpoint, and check hysteresis."""
        now_sec = int(self._clock())
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute("DELETE FROM rl_buckets WHERE expires_at <= ?", (now_sec,))
            deleted = cur.rowcount
            active_remaining = int(
                conn.execute(
                    "SELECT COUNT(*) FROM rl_buckets WHERE expires_at > ?", (now_sec,)
                ).fetchone()[0]
            )
            conn.execute("COMMIT")

            cp_row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            cp = CheckpointStats(
                busy=int(cp_row[0]),
                log_frames=int(cp_row[1]),
                checkpointed_frames=int(cp_row[2]),
            )
        finally:
            conn.close()

        if cp.busy == 1 or cp.checkpointed_frames < cp.log_frames:
            self.wal_checkpoint_busy_total += 1
            self.consecutive_busy_checkpoints += 1
            if self.consecutive_busy_checkpoints >= 3:
                logger.error(
                    "rate_limiter_wal_checkpoint_stalled",
                    consecutive_busy=self.consecutive_busy_checkpoints,
                    log_frames=cp.log_frames,
                    checkpointed_frames=cp.checkpointed_frames,
                )
            else:
                logger.warning(
                    "rate_limiter_wal_checkpoint_busy",
                    consecutive_busy=self.consecutive_busy_checkpoints,
                    log_frames=cp.log_frames,
                    checkpointed_frames=cp.checkpointed_frames,
                )
        else:
            self.consecutive_busy_checkpoints = 0

        stats = self._check_storage_thresholds()
        hysteresis_bucket_limit = int(self.max_active_buckets * 0.70)
        if (
            self.capacity_protected
            and active_remaining < hysteresis_bucket_limit
            and stats.total_bytes < self.warn_bytes
        ):
            self.capacity_protected = False
            logger.info(
                "rate_limiter_capacity_recovered",
                active_buckets=active_remaining,
                total_bytes=stats.total_bytes,
            )

        return {
            "deleted_expired": deleted,
            "active_remaining": active_remaining,
            "checkpoint_busy": cp.busy,
            "checkpoint_log_frames": cp.log_frames,
            "checkpointed_frames": cp.checkpointed_frames,
            "total_bytes": stats.total_bytes,
            "wal_bytes": stats.wal_bytes,
            "capacity_protected": self.capacity_protected,
        }

    def probe_health(self) -> bool:
        """Verify SQLite store health; exits degraded mode after 3 consecutive clean probes."""
        try:
            if self._injected_error is not None:
                raise self._injected_error
            now_sec = int(self._clock())
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "DELETE FROM rl_buckets"
                    " WHERE bucket_key = '__health_probe__' AND expires_at <= ?",
                    (now_sec,),
                )
                conn.execute("COMMIT")
                cp_row = conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
                busy = int(cp_row[0])
            finally:
                conn.close()

            stats = self.get_storage_stats()
            healthy = busy == 0 and stats.total_bytes < self.critical_bytes
            if healthy:
                self.consecutive_clean_probes += 1
                if self.degraded_mode and self.consecutive_clean_probes >= 3:
                    self.degraded_mode = False
                    with self._lock:
                        self._degraded_local_counts.clear()
                    logger.info("rate_limiter_recovered")
            else:
                self.consecutive_clean_probes = 0
            return healthy
        except Exception:
            self.consecutive_clean_probes = 0
            return False
