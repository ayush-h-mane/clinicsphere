"""Comprehensive tests for the 32 MB tmpfs SQLite WAL Fixed-Window Rate Limiter.

Covers CLOSURE-F2, CLOSURE-F3, CLOSURE-F4, INFRA-F5, and PATCH-F2:
- Multi-process shared WAL enforcement across OS processes (request #31 -> 429).
- Exact fixed-window boundary rollover & exact `Retry-After`.
- Dual nested fixed-window Auth burst protection (2/10s + 5/60s).
- Prolonged-reader WAL checkpoint starvation detection (`busy == 1`, 3-cycle stall) & recovery.
- IP-spray capacity exhaustion with ZERO silent eviction of active counters & hysteresis recovery.
- `SQLITE_FULL` degraded mode: Auth/Public/Expensive FAIL CLOSED (503) while Essential OPD uses
  non-authoritative degraded fallback + automatic recovery after 3 consecutive clean probes.
"""

from __future__ import annotations

import multiprocessing
import sqlite3
from pathlib import Path

from app.core.ratelimit.backend import (
    AUTH_LOGIN_RULES,
    ESSENTIAL_OPD_USER_RULES,
    EXPENSIVE_SEARCH_RULES,
    PUBLIC_INTAKE_RULES,
    RouteCategory,
    WindowRule,
)
from app.core.ratelimit.sqlite_wal import SQLiteWALRateLimiter


def _mp_worker_increment(db_path: str, bucket_key: str, attempts: int) -> list[int]:
    """Top-level picklable worker for Windows/Linux spawn multiprocessing verification."""
    limiter = SQLiteWALRateLimiter(db_path=db_path, busy_timeout_ms=500)
    rules = (WindowRule(limit=30, window_seconds=60),)
    return [
        limiter.check_and_increment(
            bucket_key=bucket_key,
            rules=rules,
            category=RouteCategory.EXPENSIVE,
        ).status_code
        for _ in range(attempts)
    ]


def test_multiprocess_shared_wal_enforces_exact_limit(tmp_path: Path) -> None:
    db_file = str(tmp_path / "mp_shared_rl.db")
    # Initialize schema before spawning workers
    SQLiteWALRateLimiter(db_path=db_file)

    ctx = multiprocessing.get_context("spawn")
    with ctx.Pool(processes=2) as pool:
        results = pool.starmap(
            _mp_worker_increment,
            [
                (db_file, "search:clinic1:user1", 20),
                (db_file, "search:clinic1:user1", 20),
            ],
        )

    all_statuses = results[0] + results[1]
    assert len(all_statuses) == 40
    assert all_statuses.count(200) == 30
    assert all_statuses.count(429) == 10


def test_fixed_window_rollover_and_exact_retry_after(tmp_path: Path) -> None:
    now = [1_700_000_040.0]  # window_start for 60s window is 1_700_000_040 (40 mod 60? check!)
    # Use exact multiple of 60 + 45 seconds so reset is 15 seconds away
    base = 1_700_000_040 - (1_700_000_040 % 60)
    now[0] = float(base + 45)
    limiter = SQLiteWALRateLimiter(db_path=str(tmp_path / "fw.db"), clock=lambda: now[0])
    rules = (WindowRule(limit=2, window_seconds=60),)

    d1 = limiter.check_and_increment(
        bucket_key="k1", rules=rules, category=RouteCategory.ESSENTIAL_OPD
    )
    d2 = limiter.check_and_increment(
        bucket_key="k1", rules=rules, category=RouteCategory.ESSENTIAL_OPD
    )
    d3 = limiter.check_and_increment(
        bucket_key="k1", rules=rules, category=RouteCategory.ESSENTIAL_OPD
    )
    assert d1.allowed and d1.remaining == 1
    assert d2.allowed and d2.remaining == 0
    assert not d3.allowed and d3.status_code == 429
    assert d3.reset_epoch == base + 60
    assert d3.retry_after == 15

    # Advance 15 seconds into next fixed window -> clean rollover!
    now[0] = float(base + 60)
    d4 = limiter.check_and_increment(
        bucket_key="k1", rules=rules, category=RouteCategory.ESSENTIAL_OPD
    )
    assert d4.allowed and d4.remaining == 1


def test_dual_fixed_window_auth_blocks_short_burst_and_minute_limit(tmp_path: Path) -> None:
    base = 1_700_000_000 - (1_700_000_000 % 60)
    now = [float(base)]
    limiter = SQLiteWALRateLimiter(db_path=str(tmp_path / "auth_dual.db"), clock=lambda: now[0])

    # 2/10s + 5/60s -> first 2 pass, 3rd within 10s blocked!
    assert limiter.check_and_increment(
        bucket_key="login:ip:user", rules=AUTH_LOGIN_RULES, category=RouteCategory.AUTH
    ).allowed
    assert limiter.check_and_increment(
        bucket_key="login:ip:user", rules=AUTH_LOGIN_RULES, category=RouteCategory.AUTH
    ).allowed
    burst_3rd = limiter.check_and_increment(
        bucket_key="login:ip:user", rules=AUTH_LOGIN_RULES, category=RouteCategory.AUTH
    )
    assert not burst_3rd.allowed
    assert burst_3rd.status_code == 429
    assert burst_3rd.limit == 2

    # Advance to t+10s -> 2 more allowed (total 4 in 60s window; note 3rd incremented 60s bucket too
    # or wait: let's test fresh bucket across 3 separate 10s windows to verify exact 5/60s cap)
    now[0] = float(base + 10)
    key2 = "login:ip:user2"
    for offset in (10, 20):
        now[0] = float(base + offset)
        assert limiter.check_and_increment(
            bucket_key=key2, rules=AUTH_LOGIN_RULES, category=RouteCategory.AUTH
        ).allowed
        assert limiter.check_and_increment(
            bucket_key=key2, rules=AUTH_LOGIN_RULES, category=RouteCategory.AUTH
        ).allowed
    now[0] = float(base + 30)
    # 5th attempt in 60s window allowed
    assert limiter.check_and_increment(
        bucket_key=key2, rules=AUTH_LOGIN_RULES, category=RouteCategory.AUTH
    ).allowed
    # 6th attempt in 60s window blocked even though only 2nd in this 10s sub-window!
    sixth = limiter.check_and_increment(
        bucket_key=key2, rules=AUTH_LOGIN_RULES, category=RouteCategory.AUTH
    )
    assert not sixth.allowed
    assert sixth.status_code == 429
    assert sixth.limit == 5


def test_prolonged_reader_wal_checkpoint_starvation_detection_and_recovery(tmp_path: Path) -> None:
    db_file = str(tmp_path / "wal_starve.db")
    now = [1_700_000_100.0]
    limiter = SQLiteWALRateLimiter(db_path=db_file, clock=lambda: now[0])

    # Seed one row so DB has an initial page
    limiter.check_and_increment(
        bucket_key="seed", rules=ESSENTIAL_OPD_USER_RULES, category=RouteCategory.ESSENTIAL_OPD
    )

    # Hold open a read snapshot to pin the WAL file
    reader = sqlite3.connect(db_file, isolation_level=None)
    try:
        reader.execute("BEGIN")
        reader.execute("SELECT COUNT(*) FROM rl_buckets").fetchone()

        # Perform writes AFTER reader acquired its snapshot so WAL cannot be truncated
        for idx in range(5):
            limiter.check_and_increment(
                bucket_key=f"writer:{idx}",
                rules=ESSENTIAL_OPD_USER_RULES,
                category=RouteCategory.ESSENTIAL_OPD,
            )

        # 3 maintenance cycles while reader holds snapshot -> busy == 1 detected 3 times!
        for expected_count in (1, 2, 3):
            metrics = limiter.run_maintenance()
            assert metrics["checkpoint_busy"] == 1
            assert limiter.consecutive_busy_checkpoints == expected_count
            assert limiter.wal_checkpoint_busy_total == expected_count
    finally:
        reader.execute("COMMIT")
        reader.close()

    # Once prolonged reader closes, next maintenance truncates cleanly!
    recovered = limiter.run_maintenance()
    assert recovered["checkpoint_busy"] == 0
    assert limiter.consecutive_busy_checkpoints == 0


def test_ip_spray_capacity_protection_zero_eviction_and_hysteresis(tmp_path: Path) -> None:
    base = 1_700_000_000 - (1_700_000_000 % 60)
    now = [float(base)]
    limiter = SQLiteWALRateLimiter(
        db_path=str(tmp_path / "spray.db"),
        max_active_buckets=5,
        clock=lambda: now[0],
    )
    auth_rule = (WindowRule(limit=5, window_seconds=60),)

    # Active offender builds up 4/5 attempts BEFORE capacity is exhausted
    for _ in range(4):
        assert limiter.check_and_increment(
            bucket_key="auth:offender", rules=auth_rule, category=RouteCategory.AUTH
        ).allowed

    # 4 more spoofed IPs fill table to max_active_buckets=5
    for i in range(4):
        assert limiter.check_and_increment(
            bucket_key=f"spray:{i}", rules=auth_rule, category=RouteCategory.AUTH
        ).allowed

    # New Auth key triggers CAPACITY_PROTECTED and fails closed (503)
    new_auth = limiter.check_and_increment(
        bucket_key="spray:new_auth", rules=auth_rule, category=RouteCategory.AUTH
    )
    assert not new_auth.allowed
    assert new_auth.status_code == 503
    assert new_auth.mode == "capacity-protected"
    assert limiter.capacity_protected is True

    # New Expensive key rejected 429
    new_exp = limiter.check_and_increment(
        bucket_key="spray:new_search",
        rules=EXPENSIVE_SEARCH_RULES,
        category=RouteCategory.EXPENSIVE,
    )
    assert not new_exp.allowed
    assert new_exp.status_code == 429
    assert new_exp.mode == "capacity-protected"

    # New Essential OPD key routes through bounded clinic overflow (NOT blocked!)
    new_opd = limiter.check_and_increment(
        bucket_key="opd:new_staff",
        rules=ESSENTIAL_OPD_USER_RULES,
        category=RouteCategory.ESSENTIAL_OPD,
        clinic_overflow_key="overflow:clinic:abc",
    )
    assert new_opd.allowed
    assert new_opd.mode == "capacity-protected"

    # CRITICAL (CLOSURE-F3): original offender counter (4/5) MUST NOT have been evicted!
    fifth = limiter.check_and_increment(
        bucket_key="auth:offender", rules=auth_rule, category=RouteCategory.AUTH
    )
    assert fifth.allowed and fifth.remaining == 0
    sixth = limiter.check_and_increment(
        bucket_key="auth:offender", rules=auth_rule, category=RouteCategory.AUTH
    )
    assert not sixth.allowed and sixth.status_code == 429

    # Advance past expiry and run maintenance -> hysteresis clears capacity_protected!
    now[0] = float(base + 120)
    maint = limiter.run_maintenance()
    assert maint["active_remaining"] == 0
    assert maint["capacity_protected"] is False
    assert limiter.capacity_protected is False


def test_sqlite_full_fail_closed_split_and_three_probe_recovery(tmp_path: Path) -> None:
    limiter = SQLiteWALRateLimiter(
        db_path=str(tmp_path / "degraded.db"),
        worker_count=2,
    )
    limiter._injected_error = sqlite3.OperationalError("database or disk is full")

    # Auth, Public, and Expensive MUST FAIL CLOSED (503)
    d_auth = limiter.check_and_increment(
        bucket_key="auth:1", rules=AUTH_LOGIN_RULES, category=RouteCategory.AUTH
    )
    d_pub = limiter.check_and_increment(
        bucket_key="pub:1", rules=PUBLIC_INTAKE_RULES, category=RouteCategory.PUBLIC
    )
    d_exp = limiter.check_and_increment(
        bucket_key="exp:1", rules=EXPENSIVE_SEARCH_RULES, category=RouteCategory.EXPENSIVE
    )
    assert not d_auth.allowed and d_auth.status_code == 503 and d_auth.mode == "fail-closed"
    assert not d_pub.allowed and d_pub.status_code == 503 and d_pub.mode == "fail-closed"
    assert not d_exp.allowed and d_exp.status_code == 503 and d_exp.mode == "fail-closed"
    assert limiter.degraded_mode is True

    # Essential clinical OPD uses explicitly labeled non-authoritative degraded fallback
    d_opd = limiter.check_and_increment(
        bucket_key="opd:doctor1",
        rules=ESSENTIAL_OPD_USER_RULES,
        category=RouteCategory.ESSENTIAL_OPD,
    )
    assert d_opd.allowed
    assert d_opd.mode == "degraded-fallback"
    assert d_opd.limit == 30  # ceil(60 / 2 workers)

    # Recovery requires 3 consecutive clean probes
    assert limiter.probe_health() is False
    limiter._injected_error = None
    assert limiter.probe_health() is True
    assert limiter.degraded_mode is True  # 1/3
    assert limiter.probe_health() is True
    assert limiter.degraded_mode is True  # 2/3
    assert limiter.probe_health() is True
    assert limiter.degraded_mode is False  # 3/3 recovered!

    d_after = limiter.check_and_increment(
        bucket_key="auth:1", rules=AUTH_LOGIN_RULES, category=RouteCategory.AUTH
    )
    assert d_after.allowed and d_after.mode == "shared-wal"
