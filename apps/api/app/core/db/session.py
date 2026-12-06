"""Async SQLAlchemy 2.0 engine & session factory tuned for Supavisor Transaction Mode.

Key invariants (CS-OPT-003 / CS-V2-002):
- `statement_cache_size=0` for Supavisor Transaction Pooler compatibility (port 6543).
- Bounded pool (`pool_size`, `max_overflow`, `pool_timeout=5s`, `pool_pre_ping=True`).
- Parameterized slow-query telemetry (>100 ms WARN, >500 ms ERROR — ZERO raw parameter values/PHI!).
"""

from __future__ import annotations

import time
from collections.abc import AsyncIterator
from typing import Any

from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import Settings, get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)


def _normalize_sql_template(statement: str) -> str:
    collapsed = " ".join(statement.split())
    return collapsed[:240]


def build_async_engine(settings: Settings | None = None) -> AsyncEngine:
    cfg = settings or get_settings()
    engine = create_async_engine(
        cfg.database_url,
        pool_size=cfg.db_pool_size,
        max_overflow=cfg.db_max_overflow,
        pool_timeout=cfg.db_pool_timeout_seconds,
        pool_pre_ping=True,
        connect_args={"statement_cache_size": 0},
    )

    @event.listens_for(engine.sync_engine, "before_cursor_execute")
    def _before_cursor_execute(
        conn: Any,
        _cursor: Any,
        _statement: str,
        _parameters: Any,
        _context: Any,
        _executemany: bool,
    ) -> None:
        conn.info.setdefault("_query_start_times", []).append(time.perf_counter())

    @event.listens_for(engine.sync_engine, "after_cursor_execute")
    def _after_cursor_execute(
        conn: Any,
        _cursor: Any,
        statement: str,
        _parameters: Any,
        _context: Any,
        _executemany: bool,
    ) -> None:
        starts = conn.info.get("_query_start_times")
        if not starts:
            return
        elapsed_ms = (time.perf_counter() - starts.pop()) * 1000.0
        if elapsed_ms >= cfg.db_slow_query_error_ms:
            logger.error(
                "db_slow_query",
                elapsed_ms=round(elapsed_ms, 2),
                sql_template=_normalize_sql_template(statement),
            )
        elif elapsed_ms >= cfg.db_slow_query_warn_ms:
            logger.warning(
                "db_slow_query",
                elapsed_ms=round(elapsed_ms, 2),
                sql_template=_normalize_sql_template(statement),
            )

    return engine


_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def get_engine() -> AsyncEngine:
    global _engine
    if _engine is None:
        _engine = build_async_engine()
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(
            bind=get_engine(),
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _session_factory


async def get_db_session() -> AsyncIterator[AsyncSession]:
    """Provide an explicit transaction-scoped AsyncSession (auto-rolls back on error)."""
    factory = get_session_factory()
    async with factory() as session:
        async with session.begin():
            yield session


async def check_database_readiness(engine: AsyncEngine | None = None) -> bool:
    """Execute lightweight SELECT 1 probe for /health/ready."""
    target = engine or get_engine()
    try:
        async with target.connect() as conn:
            result = await conn.execute(text("SELECT 1"))
            return result.scalar_one() == 1
    except Exception:
        return False
