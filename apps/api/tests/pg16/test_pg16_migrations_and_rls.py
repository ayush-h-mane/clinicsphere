"""Real PostgreSQL 16 Role, FORCE RLS, and NEG-19 Integration Verification Suite.

Runs in GitHub Actions CI (and locally when Docker PostgreSQL 16 is available) via:
    PG16_TEST_DATABASE_URL="postgresql+asyncpg://clinicsphere_app:...@127.0.0.1:5432/clinicsphere_ci"
    PG16_ADMIN_DATABASE_URL="postgresql+asyncpg://postgres:...@127.0.0.1:5432/clinicsphere_ci"
    PG16_ANON_DATABASE_URL="postgresql+asyncpg://anon:...@127.0.0.1:5432/clinicsphere_ci"
    PG16_AUTHENTICATED_DATABASE_URL="postgresql+asyncpg://authenticated:...@127.0.0.1:5432/clinicsphere_ci"
    pytest -m pg16

Fixture hygiene:
- CI-only `postgres` superuser (`PG16_ADMIN_DATABASE_URL`) is used EXCLUSIVELY to seed and clean up
  synthetic test rows so production RLS policies and least-privilege roles are NEVER widened.
- All RLS and privilege assertions execute strictly as the restricted roles (`clinicsphere_app`,
  `anon`, `authenticated`).
- NEVER faked with SQLite! Cleanly skips when `PG16_TEST_DATABASE_URL` is not configured.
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
PG16_ADMIN_URL = os.getenv("PG16_ADMIN_DATABASE_URL", "")
PG16_ANON_URL = os.getenv("PG16_ANON_DATABASE_URL", "")
PG16_AUTHENTICATED_URL = os.getenv("PG16_AUTHENTICATED_DATABASE_URL", "")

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
                        WHERE rolname IN (
                            'clinicsphere_app',
                            'clinicsphere_migrator',
                            'clinicsphere_worker'
                        )
                        ORDER BY rolname
                        """
                    )
                )
            ).fetchall()
            assert roles_rows == [
                ("clinicsphere_app", False),
                ("clinicsphere_migrator", False),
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

            # Verify Owner-modified ADR-03 columns exist on user_security_settings
            adr03_cols = [
                row[0]
                for row in (
                    await conn.execute(
                        text(
                            """
                            SELECT column_name
                            FROM information_schema.columns
                            WHERE table_schema = 'public'
                              AND table_name = 'user_security_settings'
                              AND column_name IN (
                                'active_clinic_id',
                                'active_clinic_session_version',
                                'active_clinic_switched_at'
                              )
                            ORDER BY column_name
                            """
                        )
                    )
                ).fetchall()
            ]
            assert adr03_cols == [
                "active_clinic_id",
                "active_clinic_session_version",
                "active_clinic_switched_at",
            ]
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_pg16_fail_closed_rls_and_self_only_auth_discovery() -> None:
    if not PG16_ADMIN_URL:
        pytest.skip(
            "PG16_ADMIN_DATABASE_URL (CI-only postgres superuser) required for fixture setup."
        )

    user_a = generate_uuid7()
    user_b = generate_uuid7()

    admin_engine = create_async_engine(PG16_ADMIN_URL, connect_args={"statement_cache_size": 0})
    app_engine = create_async_engine(PG16_APP_URL, connect_args={"statement_cache_size": 0})
    app_sessions = async_sessionmaker(app_engine, class_=AsyncSession, expire_on_commit=False)

    try:
        # Fixture seeding ONLY via CI-only postgres superuser (never widens app/migrator policies!)
        async with admin_engine.begin() as conn:
            for uid, email in (
                (user_a, f"rls_a_{user_a.hex[:8]}@synthetic.example.com"),
                (user_b, f"rls_b_{user_b.hex[:8]}@synthetic.example.com"),
            ):
                await conn.execute(
                    text("INSERT INTO users (id, email, status) VALUES (:id, :email, 'active')"),
                    {"id": uid, "email": email},
                )
                await conn.execute(
                    text(
                        "INSERT INTO user_profiles (user_id, full_name)"
                        " VALUES (:id, 'Synthetic')"
                    ),
                    {"id": uid},
                )
                await conn.execute(
                    text("INSERT INTO user_security_settings (user_id) VALUES (:id)"),
                    {"id": uid},
                )

        # 1) Fail-closed as restricted `clinicsphere_app` (NOBYPASSRLS):
        #    WITHOUT SET LOCAL context, EVERY Domain A table returns ZERO rows!
        async with app_sessions() as session:
            async with session.begin():
                assert (await session.execute(text("SELECT COUNT(*) FROM users"))).scalar_one() == 0
                assert (
                    await session.execute(text("SELECT COUNT(*) FROM user_profiles"))
                ).scalar_one() == 0
                assert (
                    await session.execute(text("SELECT COUNT(*) FROM user_security_settings"))
                ).scalar_one() == 0

        # 2) `auth_discovery` contour bound to user_a sees ONLY user_a across all 3 tables!
        async with app_sessions() as session:
            async with session.begin():
                await bind_tenant_context(
                    session,
                    TenantContext(contour="auth_discovery", user_id=user_a, request_id="pg16-test"),
                )
                user_ids = [
                    row[0]
                    for row in (await session.execute(text("SELECT id FROM users"))).fetchall()
                ]
                profile_ids = [
                    row[0]
                    for row in (
                        await session.execute(text("SELECT user_id FROM user_profiles"))
                    ).fetchall()
                ]
                sec_ids = [
                    row[0]
                    for row in (
                        await session.execute(text("SELECT user_id FROM user_security_settings"))
                    ).fetchall()
                ]
                assert user_ids == [user_a]
                assert profile_ids == [user_a]
                assert sec_ids == [user_a]
    finally:
        # Fixture cleanup strictly via CI-only postgres superuser
        async with admin_engine.begin() as conn:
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
        await admin_engine.dispose()
        await app_engine.dispose()


@pytest.mark.asyncio
async def test_pg16_neg19_anon_and_authenticated_cannot_query_users() -> None:
    if not PG16_ADMIN_URL:
        pytest.skip("PG16_ADMIN_DATABASE_URL required to verify NEG-19 privilege metadata.")

    admin_dsn = PG16_ADMIN_URL.replace("postgresql+asyncpg://", "postgresql://")
    admin_conn = await asyncpg.connect(admin_dsn)
    try:
        for role in ("anon", "authenticated"):
            for table in ("public.users", "public.user_profiles", "public.user_security_settings"):
                has_priv = await admin_conn.fetchval(
                    "SELECT has_table_privilege($1, $2, 'SELECT')",
                    role,
                    table,
                )
                assert has_priv is False, f"NEG-19 VIOLATION: {role} has SELECT on {table}!"
    finally:
        await admin_conn.close()

    # Also verify directly by connecting as restricted `anon` & `authenticated` roles!
    for label, raw_url in (("anon", PG16_ANON_URL), ("authenticated", PG16_AUTHENTICATED_URL)):
        if not raw_url:
            continue
        dsn = raw_url.replace("postgresql+asyncpg://", "postgresql://")
        conn = await asyncpg.connect(dsn)
        try:
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await conn.fetch("SELECT 1 FROM public.users")
        finally:
            await conn.close()
        assert label in {"anon", "authenticated"}
