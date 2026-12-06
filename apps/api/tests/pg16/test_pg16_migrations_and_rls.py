"""Real PostgreSQL 16 Role, FORCE RLS, and NEG-19 Integration Verification Suite.

Runs in GitHub Actions CI (and locally when Docker PostgreSQL 16 is available) via:
    PG16_TEST_DATABASE_URL="postgresql+asyncpg://clinicsphere_app:...@127.0.0.1:5432/clinicsphere_ci"
    PG16_MIGRATOR_DATABASE_URL="postgresql+asyncpg://clinicsphere_migrator:...@127.0.0.1:5432/clinicsphere_ci"
    pytest -m pg16

NEVER faked with SQLite! Cleanly skips when `PG16_TEST_DATABASE_URL` is not configured.
"""

from __future__ import annotations

import os

import asyncpg
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.db.tenant_context import TenantContext, bind_tenant_context
from app.core.uuid7 import generate_uuid7

PG16_APP_URL = os.getenv("PG16_TEST_DATABASE_URL", "")
PG16_MIGRATOR_URL = os.getenv("PG16_MIGRATOR_DATABASE_URL", "")

pytestmark = [
    pytest.mark.pg16,
    pytest.mark.skipif(
        not PG16_APP_URL,
        reason="PG16_TEST_DATABASE_URL not set; runs in CI or Docker with real PostgreSQL 16.",
    ),
]


@pytest.mark.asyncio
async def test_pg16_roles_nobypassrls_and_force_rls_enabled() -> None:
    engine = create_async_engine(PG16_APP_URL, connect_args={"statement_cache_size": 0})
    try:
        async with engine.connect() as conn:
            roles_rows = (
                await conn.execute(
                    text(
                        """
                        SELECT rolname, rolbypassrls
                        FROM pg_roles
                        WHERE rolname IN ('clinicsphere_app', 'clinicsphere_worker')
                        ORDER BY rolname
                        """
                    )
                )
            ).fetchall()
            assert roles_rows == [
                ("clinicsphere_app", False),
                ("clinicsphere_worker", False),
            ]

            rls_rows = (
                await conn.execute(
                    text(
                        """
                        SELECT relname, relrowsecurity, relforcerowsecurity
                        FROM pg_class
                        WHERE relname IN ('users', 'user_profiles', 'user_security_settings')
                        ORDER BY relname
                        """
                    )
                )
            ).fetchall()
            assert rls_rows == [
                ("user_profiles", True, True),
                ("user_security_settings", True, True),
                ("users", True, True),
            ]
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_pg16_fail_closed_rls_and_self_only_auth_discovery() -> None:
    if not PG16_MIGRATOR_URL:
        pytest.skip("PG16_MIGRATOR_DATABASE_URL required to seed synthetic PG16 test rows.")

    user_a = generate_uuid7()
    user_b = generate_uuid7()

    migrator_engine = create_async_engine(
        PG16_MIGRATOR_URL, connect_args={"statement_cache_size": 0}
    )
    app_engine = create_async_engine(PG16_APP_URL, connect_args={"statement_cache_size": 0})
    app_sessions = async_sessionmaker(app_engine, class_=AsyncSession, expire_on_commit=False)

    try:
        # Seed two synthetic users using migrator role
        async with migrator_engine.begin() as conn:
            for uid, email in (
                (user_a, f"rls_a_{user_a.hex[:8]}@synthetic.local"),
                (user_b, f"rls_b_{user_b.hex[:8]}@synthetic.local"),
            ):
                await conn.execute(
                    text(
                        "INSERT INTO users (id, email, status) VALUES (:id, :email, 'active')"
                    ),
                    {"id": uid, "email": email},
                )
                await conn.execute(
                    text(
                        "INSERT INTO user_profiles (user_id, full_name) VALUES (:id, 'Synthetic')"
                    ),
                    {"id": uid},
                )
                await conn.execute(
                    text(
                        "INSERT INTO user_security_settings (user_id) VALUES (:id)"
                    ),
                    {"id": uid},
                )

        # 1) Fail-closed: WITHOUT SET LOCAL context, clinicsphere_app sees ZERO rows!
        async with app_sessions() as session:
            async with session.begin():
                cnt = (await session.execute(text("SELECT COUNT(*) FROM users"))).scalar_one()
                assert cnt == 0

        # 2) auth_discovery contour bound to user_a sees ONLY user_a (never user_b!)
        async with app_sessions() as session:
            async with session.begin():
                await bind_tenant_context(
                    session,
                    TenantContext(contour="auth_discovery", user_id=user_a, request_id="pg16-test"),
                )
                ids = [
                    row[0]
                    for row in (await session.execute(text("SELECT id FROM users"))).fetchall()
                ]
                assert ids == [user_a]
    finally:
        async with migrator_engine.begin() as conn:
            await conn.execute(
                text("DELETE FROM user_security_settings WHERE user_id IN (:a, :b)"),
                {"a": user_a, "b": user_b},
            )
            await conn.execute(
                text("DELETE FROM user_profiles WHERE user_id IN (:a, :b)"),
                {"a": user_a, "b": user_b},
            )
            await conn.execute(
                text("DELETE FROM users WHERE id IN (:a, :b)"),
                {"a": user_a, "b": user_b},
            )
        await migrator_engine.dispose()
        await app_engine.dispose()


@pytest.mark.asyncio
async def test_pg16_neg19_anon_and_authenticated_cannot_query_users() -> None:
    if not PG16_MIGRATOR_URL:
        pytest.skip("PG16_MIGRATOR_DATABASE_URL required to test NEG-19 role privileges.")

    # Use raw asyncpg DSN converted from SQLAlchemy URL
    dsn = PG16_MIGRATOR_URL.replace("postgresql+asyncpg://", "postgresql://")
    conn = await asyncpg.connect(dsn)
    try:
        for role in ("anon", "authenticated"):
            has_priv = await conn.fetchval(
                "SELECT has_table_privilege($1, 'public.users', 'SELECT')",
                role,
            )
            assert has_priv is False, f"NEG-19 VIOLATION: role {role} has SELECT on public.users!"
    finally:
        await conn.close()
