"""Real PostgreSQL 16 Phase 2 Integration Suite — Composite FKs, FORCE RLS, NEG-01/05/14/19.

Fixture hygiene:
- Uses CI-only `postgres` superuser (`PG16_ADMIN_DATABASE_URL`) STRICTLY for fixture seeding
  and cleanup so production RLS policies and roles are never widened.
- Executes ALL assertions strictly as restricted roles (`clinicsphere_app` `NOBYPASSRLS`,
  `anon`, `authenticated`).
- NEVER faked with SQLite! Cleanly skips locally when `PG16_TEST_DATABASE_URL` is unset.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from collections.abc import Coroutine
from datetime import UTC, datetime
from typing import Any

import asyncpg
import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.db.tenant_context import TenantContext, bind_tenant_context
from app.core.errors import ProblemError
from app.core.security.jwks import VerifiedTokenClaims
from app.core.security.session_binding import VerifiedSessionBinding
from app.core.uuid7 import generate_uuid7
from app.modules.auth.dependencies import AuthenticatedPrincipal, TenantPrincipal
from app.modules.auth.repository import (
    ActiveClinicMembershipContext,
    RepositoryMembershipRequiredError,
    SqlAlchemyAuthRepository,
)
from app.modules.rbac.catalog import ROLES_BY_CODE, resolve_permissions_for_roles
from app.modules.tenants.repository import (
    ClinicMemberRecord,
    SqlAlchemyTenantRepository,
    clinic_owner_mutation_lock_key,
)

PG16_APP_URL = os.getenv("PG16_TEST_DATABASE_URL", "")
PG16_ADMIN_URL = os.getenv("PG16_ADMIN_DATABASE_URL", "")
PG16_ANON_URL = os.getenv("PG16_ANON_DATABASE_URL", "")
PG16_AUTHENTICATED_URL = os.getenv("PG16_AUTHENTICATED_DATABASE_URL", "")

PHASE2_TABLES = (
    "clinic_memberships",
    "clinics",
    "membership_roles",
    "permissions",
    "role_permissions",
    "roles",
)

pytestmark = [
    pytest.mark.pg16,
    pytest.mark.skipif(
        not PG16_APP_URL,
        reason="PG16_TEST_DATABASE_URL not set; runs in CI or Docker with real PostgreSQL 16.",
    ),
]


@pytest.mark.asyncio
async def test_pg16_phase2_force_rls_seeded_catalog_and_least_privilege_grants() -> None:
    if not PG16_ADMIN_URL:
        pytest.skip("PG16_ADMIN_DATABASE_URL required for privilege verification.")

    app_engine = create_async_engine(PG16_APP_URL, connect_args={"statement_cache_size": 0})
    admin_engine = create_async_engine(PG16_ADMIN_URL, connect_args={"statement_cache_size": 0})
    app_sessions = async_sessionmaker(app_engine, class_=AsyncSession, expire_on_commit=False)

    try:
        # 1) All 6 Phase 2 tables have ENABLE + FORCE ROW LEVEL SECURITY
        async with app_engine.connect() as conn:
            rls_rows = (
                await conn.execute(
                    text(
                        """
                        SELECT relname, relrowsecurity, relforcerowsecurity
                        FROM pg_class
                        WHERE relname IN (
                            'clinics', 'clinic_memberships', 'roles',
                            'permissions', 'role_permissions', 'membership_roles'
                        )
                        ORDER BY relname
                        """
                    )
                )
            ).fetchall()
            assert set(rls_rows) == {(tbl, True, True) for tbl in PHASE2_TABLES}

        # 2) Seeded catalog counts visible under valid contour (5 roles, 74 canonical permissions)
        async with app_sessions() as session:
            async with session.begin():
                await bind_tenant_context(
                    session,
                    TenantContext(contour="auth_discovery", request_id="pg16-p2-catalog"),
                )
                role_cnt = (await session.execute(text("SELECT COUNT(*) FROM roles"))).scalar_one()
                perm_cnt = (
                    await session.execute(text("SELECT COUNT(*) FROM permissions"))
                ).scalar_one()
                assert role_cnt == 5
                assert perm_cnt == 74

        # 3) Least-privilege grants verified via PostgreSQL catalog
        async with admin_engine.connect() as conn:
            # clinicsphere_app: NO DELETE on clinics / clinic_memberships; NO writes on RBAC catalog
            for tbl in ("public.clinics", "public.clinic_memberships"):
                can_del = (
                    await conn.execute(
                        text("SELECT has_table_privilege('clinicsphere_app', :t, 'DELETE')"),
                        {"t": tbl},
                    )
                ).scalar_one()
                assert can_del is False
            for tbl in ("public.roles", "public.permissions", "public.role_permissions"):
                for priv in ("INSERT", "UPDATE", "DELETE"):
                    has_p = (
                        await conn.execute(
                            text("SELECT has_table_privilege('clinicsphere_app', :t, :p)"),
                            {"t": tbl, "p": priv},
                        )
                    ).scalar_one()
                    assert has_p is False
            # NEG-19: anon & authenticated have ZERO SELECT on all 6 Phase 2 tables
            for role in ("anon", "authenticated"):
                for tbl in PHASE2_TABLES:
                    has_sel = (
                        await conn.execute(
                            text("SELECT has_table_privilege(:r, :t, 'SELECT')"),
                            {"r": role, "t": f"public.{tbl}"},
                        )
                    ).scalar_one()
                    assert has_sel is False

        # Direct connection NEG-19 check as anon & authenticated
        for raw_url in (PG16_ANON_URL, PG16_AUTHENTICATED_URL):
            if not raw_url:
                continue
            dsn = raw_url.replace("postgresql+asyncpg://", "postgresql://")
            raw_conn = await asyncpg.connect(dsn)
            try:
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    await raw_conn.fetch("SELECT 1 FROM public.clinics")
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    await raw_conn.fetch("SELECT 1 FROM public.clinic_memberships")
            finally:
                await raw_conn.close()
    finally:
        await admin_engine.dispose()
        await app_engine.dispose()


@pytest.mark.asyncio
async def test_pg16_phase2_composite_fks_cross_tenant_rls_and_live_adr03_neg05() -> None:
    if not PG16_ADMIN_URL:
        pytest.skip("PG16_ADMIN_DATABASE_URL required for CI-only fixture setup.")

    clinic_a = generate_uuid7()
    clinic_b = generate_uuid7()
    clinic_unjoined = generate_uuid7()
    owner_a = generate_uuid7()
    multi_user = generate_uuid7()
    user_b_only = generate_uuid7()
    mem_owner_a = generate_uuid7()
    mem_multi_a = generate_uuid7()
    mem_multi_b = generate_uuid7()
    mem_b_only = generate_uuid7()

    admin_engine = create_async_engine(PG16_ADMIN_URL, connect_args={"statement_cache_size": 0})
    app_engine = create_async_engine(
        PG16_APP_URL, pool_size=2, max_overflow=0, connect_args={"statement_cache_size": 0}
    )
    app_sessions = async_sessionmaker(app_engine, class_=AsyncSession, expire_on_commit=False)

    try:
        # CI-only superuser seeds synthetic clinics, users, memberships, and role assignments
        async with admin_engine.begin() as conn:
            for uid, email, name in (
                (owner_a, f"own_{owner_a.hex[:8]}@synthetic.example.com", "Owner A"),
                (multi_user, f"mul_{multi_user.hex[:8]}@synthetic.example.com", "Dr Multi"),
                (user_b_only, f"usb_{user_b_only.hex[:8]}@synthetic.example.com", "Clinic B Staff"),
            ):
                await conn.execute(
                    text("INSERT INTO users (id, email, status) VALUES (:id, :email, 'active')"),
                    {"id": uid, "email": email},
                )
                await conn.execute(
                    text("INSERT INTO user_profiles (user_id, full_name) VALUES (:id, :name)"),
                    {"id": uid, "name": name},
                )
                await conn.execute(
                    text("INSERT INTO user_security_settings (user_id) VALUES (:id)"),
                    {"id": uid},
                )

            for cid, slug, code, name in (
                (clinic_a, f"ca-{clinic_a.hex[:6]}", f"CA{clinic_a.hex[:6]}", "Clinic A"),
                (clinic_b, f"cb-{clinic_b.hex[:6]}", f"CB{clinic_b.hex[:6]}", "Clinic B"),
                (
                    clinic_unjoined,
                    f"cu-{clinic_unjoined.hex[:6]}",
                    f"CU{clinic_unjoined.hex[:6]}",
                    "Clinic Unjoined",
                ),
            ):
                await conn.execute(
                    text(
                        "INSERT INTO clinics"
                        " (id, slug, clinic_code, name, phone, email, address_line1, city,"
                        " pincode, status)"
                        " VALUES (:id, :slug, :code, :name, '+919000000000', 'c@example.com',"
                        " '100 Main', 'Bengaluru', '560001', 'active')"
                    ),
                    {"id": cid, "slug": slug, "code": code, "name": name},
                )

            for mid, cid, uid, role_code in (
                (mem_owner_a, clinic_a, owner_a, "clinic_owner"),
                (mem_multi_a, clinic_a, multi_user, "doctor"),
                (mem_multi_b, clinic_b, multi_user, "receptionist"),
                (mem_b_only, clinic_b, user_b_only, "clinic_owner"),
            ):
                await conn.execute(
                    text(
                        "INSERT INTO clinic_memberships (id, clinic_id, user_id, status)"
                        " VALUES (:id, :cid, :uid, 'active')"
                    ),
                    {"id": mid, "cid": cid, "uid": uid},
                )
                await conn.execute(
                    text(
                        "INSERT INTO membership_roles (id, clinic_id, membership_id, role_id)"
                        " VALUES (:id, :cid, :mid, :rid)"
                    ),
                    {
                        "id": generate_uuid7(),
                        "cid": cid,
                        "mid": mid,
                        "rid": ROLES_BY_CODE[role_code].id,
                    },
                )

            # Set initial active clinics validly matching clinic_memberships
            await conn.execute(
                text(
                    "UPDATE user_security_settings SET active_clinic_id = :cid"
                    " WHERE user_id = :uid"
                ),
                {"cid": clinic_a, "uid": owner_a},
            )
            await conn.execute(
                text(
                    "UPDATE user_security_settings SET active_clinic_id = :cid"
                    " WHERE user_id = :uid"
                ),
                {"cid": clinic_a, "uid": multi_user},
            )

        # 1) COMPOSITE FK PROOF #1: membership_roles rejects cross-clinic (clinic_b, mem_multi_a)!
        with pytest.raises(IntegrityError):
            async with admin_engine.begin() as conn:
                await conn.execute(
                    text(
                        "INSERT INTO membership_roles (id, clinic_id, membership_id, role_id)"
                        " VALUES (:id, :cid, :mid, :rid)"
                    ),
                    {
                        "id": generate_uuid7(),
                        "cid": clinic_b,
                        "mid": mem_multi_a,  # belongs to clinic_a!
                        "rid": ROLES_BY_CODE["nurse"].id,
                    },
                )

        # 2) COMPOSITE FK PROOF #2 (ADR-03): user_security_settings.active_clinic_id rejects
        #    any clinic where user_id has NO clinic_memberships row!
        with pytest.raises(IntegrityError):
            async with admin_engine.begin() as conn:
                await conn.execute(
                    text(
                        "UPDATE user_security_settings SET active_clinic_id = :cid"
                        " WHERE user_id = :uid"
                    ),
                    {"cid": clinic_unjoined, "uid": multi_user},
                )

        # 3) FAIL-CLOSED RLS (NEG-14): without SET LOCAL, clinicsphere_app sees ZERO rows!
        async with app_sessions() as session:
            async with session.begin():
                for stmt in (
                    text("SELECT COUNT(*) FROM clinics"),
                    text("SELECT COUNT(*) FROM clinic_memberships"),
                    text("SELECT COUNT(*) FROM roles"),
                    text("SELECT COUNT(*) FROM permissions"),
                    text("SELECT COUNT(*) FROM role_permissions"),
                    text("SELECT COUNT(*) FROM membership_roles"),
                ):
                    assert (await session.execute(stmt)).scalar_one() == 0

        # 4) CROSS-TENANT ISOLATION (NEG-01): tenant_staff bound to Clinic A sees ONLY Clinic A!
        async with app_sessions() as session:
            async with session.begin():
                await bind_tenant_context(
                    session,
                    TenantContext(
                        contour="tenant_staff",
                        user_id=owner_a,
                        clinic_id=clinic_a,
                        roles=("clinic_owner",),
                        request_id="pg16-neg01",
                    ),
                )
                seen_clinics = [
                    r[0] for r in (await session.execute(text("SELECT id FROM clinics"))).fetchall()
                ]
                seen_members = {
                    r[0]
                    for r in (
                        await session.execute(text("SELECT user_id FROM clinic_memberships"))
                    ).fetchall()
                }
                seen_users = {
                    r[0] for r in (await session.execute(text("SELECT id FROM users"))).fetchall()
                }
                assert seen_clinics == [clinic_a]
                assert seen_members == {owner_a, multi_user}
                assert user_b_only not in seen_users

        # 5) POOLED TRANSACTION CLEANUP (NEG-14): next txn without SET LOCAL sees ZERO rows!
        async with app_sessions() as session:
            async with session.begin():
                assert (
                    await session.execute(text("SELECT COUNT(*) FROM clinics"))
                ).scalar_one() == 0
                assert (
                    await session.execute(text("SELECT COUNT(*) FROM clinic_memberships"))
                ).scalar_one() == 0

        # 6) LIVE SqlAlchemyAuthRepository + SqlAlchemyTenantRepository (ADR-03 + NEG-05!)
        auth_repo = SqlAlchemyAuthRepository(app_sessions)
        tenant_repo = SqlAlchemyTenantRepository(app_sessions)

        mems = await auth_repo.list_user_memberships(user_id=multi_user, request_id="pg16-me")
        assert {m.clinic_id for m in mems} == {clinic_a, clinic_b}
        assert (
            await auth_repo.is_active_member_of_clinic(
                user_id=multi_user, clinic_id=clinic_a, request_id="pg16-chk"
            )
            is True
        )
        assert (
            await auth_repo.is_active_member_of_clinic(
                user_id=multi_user, clinic_id=clinic_unjoined, request_id="pg16-chk"
            )
            is False
        )

        # Owner A suspends Dr Multi at Clinic A via real SqlAlchemyTenantRepository under RLS!
        owner_state = await auth_repo.get_user_state(user_id=owner_a, request_id="pg16-own")
        assert owner_state is not None
        now = datetime.now(UTC)
        owner_principal = AuthenticatedPrincipal(
            claims=VerifiedTokenClaims(
                user_id=owner_a, email=owner_state.email, aal="aal2", iat=now, exp=now
            ),
            session_binding=VerifiedSessionBinding(
                jti=generate_uuid7(),
                user_id=owner_a,
                clinic_id=clinic_a,
                clinic_session_version=owner_state.active_clinic_session_version,
                issued_at=now,
                expires_at=now,
            ),
            user_state=owner_state,
            access_token="synthetic",  # noqa: S106
            raw_session_binding="synthetic",
        )
        owner_tenant = TenantPrincipal(
            principal=owner_principal,
            clinic_ctx=ActiveClinicMembershipContext(
                clinic_id=clinic_a,
                clinic_slug="ca",
                clinic_code="CA",
                clinic_name="Clinic A",
                clinic_status="active",
                membership_id=mem_owner_a,
                membership_status="active",
                auth_version=1,
                role_codes=("clinic_owner",),
            ),
            permissions=resolve_permissions_for_roles(("clinic_owner",)),
        )

        updated = await tenant_repo.update_clinic_member(
            tenant=owner_tenant,
            membership_id=mem_multi_a,
            status="suspended",
            role_codes=None,
            suspension_reason="PG16 NEG-05 test",
            request_id="pg16-susp",
        )
        assert updated.status == "suspended"
        assert updated.auth_version == 2

        # Live membership check immediately rejects suspended Clinic A, while Clinic B switch works!
        assert (
            await auth_repo.is_active_member_of_clinic(
                user_id=multi_user, clinic_id=clinic_a, request_id="pg16-chk-after"
            )
            is False
        )
        with pytest.raises(RepositoryMembershipRequiredError):
            await auth_repo.commit_active_clinic_switch(
                user_id=multi_user,
                target_clinic_id=clinic_a,
                expected_version=0,
                switched_at=now,
                request_id="pg16-sw-fail",
            )

        sw_b = await auth_repo.commit_active_clinic_switch(
            user_id=multi_user,
            target_clinic_id=clinic_b,
            expected_version=0,
            switched_at=now,
            request_id="pg16-sw-b",
        )
        assert sw_b.switched is True
        assert sw_b.state.active_clinic_id == clinic_b
        assert sw_b.state.active_clinic_session_version == 1
        assert sw_b.state.sessions_revoked_before is None
    finally:
        # Clean up in reverse FK order via CI-only postgres superuser
        async with admin_engine.begin() as conn:
            await conn.execute(
                text(
                    "UPDATE user_security_settings SET active_clinic_id = NULL"
                    " WHERE user_id IN (:u1, :u2, :u3)"
                ),
                {"u1": owner_a, "u2": multi_user, "u3": user_b_only},
            )
            await conn.execute(
                text("DELETE FROM membership_roles WHERE clinic_id IN (:c1, :c2, :c3)"),
                {"c1": clinic_a, "c2": clinic_b, "c3": clinic_unjoined},
            )
            await conn.execute(
                text("DELETE FROM clinic_memberships WHERE clinic_id IN (:c1, :c2, :c3)"),
                {"c1": clinic_a, "c2": clinic_b, "c3": clinic_unjoined},
            )
            await conn.execute(
                text("DELETE FROM clinics WHERE id IN (:c1, :c2, :c3)"),
                {"c1": clinic_a, "c2": clinic_b, "c3": clinic_unjoined},
            )
            await conn.execute(
                text("DELETE FROM user_security_settings WHERE user_id IN (:u1, :u2, :u3)"),
                {"u1": owner_a, "u2": multi_user, "u3": user_b_only},
            )
            await conn.execute(
                text("DELETE FROM user_profiles WHERE user_id IN (:u1, :u2, :u3)"),
                {"u1": owner_a, "u2": multi_user, "u3": user_b_only},
            )
            await conn.execute(
                text("DELETE FROM users WHERE id IN (:u1, :u2, :u3)"),
                {"u1": owner_a, "u2": multi_user, "u3": user_b_only},
            )
        await admin_engine.dispose()
        await app_engine.dispose()


@pytest.mark.asyncio
async def test_pg16_phase2_concurrent_owner_removal_preserves_last_active_owner() -> None:
    """Proves real PostgreSQL 16 per-clinic advisory-lock serialization prevents two concurrent
    transactions from removing or suspending all active `clinic_owner` memberships."""
    if not PG16_ADMIN_URL:
        pytest.skip("PG16_ADMIN_DATABASE_URL required for CI-only fixture setup.")

    clinic_c = generate_uuid7()
    owner_1 = generate_uuid7()
    owner_2 = generate_uuid7()
    mem_1 = generate_uuid7()
    mem_2 = generate_uuid7()
    email_1 = f"own1_{owner_1.hex[:8]}@synthetic.example.com"
    email_2 = f"own2_{owner_2.hex[:8]}@synthetic.example.com"

    admin_engine = create_async_engine(
        PG16_ADMIN_URL, pool_size=3, max_overflow=0, connect_args={"statement_cache_size": 0}
    )
    app_engine = create_async_engine(
        PG16_APP_URL, pool_size=4, max_overflow=0, connect_args={"statement_cache_size": 0}
    )
    app_sessions = async_sessionmaker(app_engine, class_=AsyncSession, expire_on_commit=False)

    async def _count_active_owners() -> int:
        async with admin_engine.connect() as conn:
            return int(
                (
                    await conn.execute(
                        text(
                            """
                            SELECT COUNT(*)
                            FROM clinic_memberships cm
                            JOIN membership_roles mr
                              ON mr.clinic_id = cm.clinic_id
                             AND mr.membership_id = cm.id
                            WHERE cm.clinic_id = :cid
                              AND cm.status = 'active'
                              AND mr.role_id = :rid
                            """
                        ),
                        {"cid": clinic_c, "rid": ROLES_BY_CODE["clinic_owner"].id},
                    )
                ).scalar_one()
            )

    async def _run_serialized_race(
        coro_a: Coroutine[Any, Any, ClinicMemberRecord],
        coro_b: Coroutine[Any, Any, ClinicMemberRecord],
    ) -> list[ClinicMemberRecord | BaseException]:
        lock_key = clinic_owner_mutation_lock_key(clinic_c)
        task_a: asyncio.Task[ClinicMemberRecord] | None = None
        task_b: asyncio.Task[ClinicMemberRecord] | None = None
        try:
            async with admin_engine.begin() as blocker_conn:
                blocker_pid = int(
                    (await blocker_conn.execute(text("SELECT pg_backend_pid()"))).scalar_one()
                )
                await blocker_conn.execute(
                    text(
                        "SELECT pg_advisory_xact_lock("
                        "hashtextextended(CAST(:lock_key AS text), 0))"
                    ),
                    {"lock_key": lock_key},
                )
                task_a = asyncio.create_task(coro_a)
                task_b = asyncio.create_task(coro_b)

                # Confirm via live pg_locks that BOTH transactions are simultaneously open and
                # contending on the exact same per-clinic advisory lock before releasing it.
                waiters = 0
                deadline = asyncio.get_running_loop().time() + 10.0
                while asyncio.get_running_loop().time() < deadline:
                    if task_a.done() or task_b.done():
                        break
                    async with admin_engine.connect() as probe_conn:
                        waiters = int(
                            (
                                await probe_conn.execute(
                                    text(
                                        """
                                        SELECT COUNT(*)
                                        FROM pg_locks waiter
                                        JOIN pg_locks holder
                                          ON holder.locktype = 'advisory'
                                         AND holder.granted = true
                                         AND holder.pid = :blocker_pid
                                         AND waiter.locktype = 'advisory'
                                         AND waiter.granted = false
                                         AND waiter.database = holder.database
                                         AND waiter.classid = holder.classid
                                         AND waiter.objid = holder.objid
                                         AND waiter.objsubid = holder.objsubid
                                        """
                                    ),
                                    {"blocker_pid": blocker_pid},
                                )
                            ).scalar_one()
                        )
                    if waiters == 2:
                        break
                    await asyncio.sleep(0.02)

                assert waiters == 2, f"Expected 2 PG16 advisory-lock waiters, got {waiters}"

            return list(await asyncio.gather(task_a, task_b, return_exceptions=True))
        except BaseException:
            for task in (task_a, task_b):
                if task is not None and not task.done():
                    task.cancel()
            if task_a is not None and task_b is not None:
                await asyncio.gather(task_a, task_b, return_exceptions=True)
            raise

    try:
        async with admin_engine.begin() as conn:
            for uid, email, name in (
                (owner_1, email_1, "Owner One"),
                (owner_2, email_2, "Owner Two"),
            ):
                await conn.execute(
                    text("INSERT INTO users (id, email, status) VALUES (:id, :email, 'active')"),
                    {"id": uid, "email": email},
                )
                await conn.execute(
                    text("INSERT INTO user_profiles (user_id, full_name) VALUES (:id, :name)"),
                    {"id": uid, "name": name},
                )
                await conn.execute(
                    text("INSERT INTO user_security_settings (user_id) VALUES (:id)"),
                    {"id": uid},
                )

            await conn.execute(
                text(
                    "INSERT INTO clinics"
                    " (id, slug, clinic_code, name, phone, email, address_line1, city,"
                    " pincode, status)"
                    " VALUES (:id, :slug, :code, 'Race Test Clinic', '+919000000001',"
                    " 'race@example.com', '200 Race Rd', 'Bengaluru', '560002', 'active')"
                ),
                {"id": clinic_c, "slug": f"rc-{clinic_c.hex[:6]}", "code": f"RC{clinic_c.hex[:6]}"},
            )

            for mid, uid in ((mem_1, owner_1), (mem_2, owner_2)):
                await conn.execute(
                    text(
                        "INSERT INTO clinic_memberships (id, clinic_id, user_id, status)"
                        " VALUES (:id, :cid, :uid, 'active')"
                    ),
                    {"id": mid, "cid": clinic_c, "uid": uid},
                )
                await conn.execute(
                    text(
                        "INSERT INTO membership_roles (id, clinic_id, membership_id, role_id)"
                        " VALUES (:id, :cid, :mid, :rid)"
                    ),
                    {
                        "id": generate_uuid7(),
                        "cid": clinic_c,
                        "mid": mid,
                        "rid": ROLES_BY_CODE["clinic_owner"].id,
                    },
                )
                await conn.execute(
                    text(
                        "UPDATE user_security_settings SET active_clinic_id = :cid"
                        " WHERE user_id = :uid"
                    ),
                    {"cid": clinic_c, "uid": uid},
                )

        auth_repo = SqlAlchemyAuthRepository(app_sessions)
        tenant_repo = SqlAlchemyTenantRepository(app_sessions)
        now = datetime.now(UTC)

        async def _build_owner_tenant(uid: uuid.UUID, mid: uuid.UUID) -> TenantPrincipal:
            state = await auth_repo.get_user_state(user_id=uid, request_id="pg16-race-state")
            assert state is not None
            principal = AuthenticatedPrincipal(
                claims=VerifiedTokenClaims(
                    user_id=uid, email=state.email, aal="aal2", iat=now, exp=now
                ),
                session_binding=VerifiedSessionBinding(
                    jti=generate_uuid7(),
                    user_id=uid,
                    clinic_id=clinic_c,
                    clinic_session_version=state.active_clinic_session_version,
                    issued_at=now,
                    expires_at=now,
                ),
                user_state=state,
                access_token="synthetic",  # noqa: S106
                raw_session_binding="synthetic",
            )
            return TenantPrincipal(
                principal=principal,
                clinic_ctx=ActiveClinicMembershipContext(
                    clinic_id=clinic_c,
                    clinic_slug="rc",
                    clinic_code="RC",
                    clinic_name="Race Test Clinic",
                    clinic_status="active",
                    membership_id=mid,
                    membership_status="active",
                    auth_version=1,
                    role_codes=("clinic_owner",),
                ),
                permissions=resolve_permissions_for_roles(("clinic_owner",)),
            )

        tenant_1 = await _build_owner_tenant(owner_1, mem_1)
        tenant_2 = await _build_owner_tenant(owner_2, mem_2)

        # Case 1: Owner 1 suspends self concurrently with Owner 2 demoting self to doctor.
        # Exactly one MUST commit and the other MUST fail with 409 LAST_CLINIC_OWNER_PROTECTED.
        res_1 = await _run_serialized_race(
            tenant_repo.update_clinic_member(
                tenant=tenant_1,
                membership_id=mem_1,
                status="suspended",
                role_codes=None,
                suspension_reason="Concurrent self-suspend race",
                request_id="pg16-race-1a",
            ),
            tenant_repo.update_clinic_member(
                tenant=tenant_2,
                membership_id=mem_2,
                status=None,
                role_codes=["doctor"],
                suspension_reason=None,
                request_id="pg16-race-1b",
            ),
        )
        ok_1 = [r for r in res_1 if isinstance(r, ClinicMemberRecord)]
        err_1 = [r for r in res_1 if isinstance(r, BaseException)]
        assert len(ok_1) == 1
        assert len(err_1) == 1
        assert isinstance(err_1[0], ProblemError)
        assert err_1[0].status_code == 409
        assert err_1[0].code == "LAST_CLINIC_OWNER_PROTECTED"
        assert await _count_active_owners() == 1

        # Reset both owners to active clinic_owner for Case 2
        async with admin_engine.begin() as conn:
            await conn.execute(
                text(
                    "UPDATE clinic_memberships"
                    " SET status = 'active', suspended_at = NULL, access_revoked_at = NULL"
                    " WHERE id IN (:m1, :m2)"
                ),
                {"m1": mem_1, "m2": mem_2},
            )
            await conn.execute(
                text("DELETE FROM membership_roles WHERE clinic_id = :cid"),
                {"cid": clinic_c},
            )
            for mid in (mem_1, mem_2):
                await conn.execute(
                    text(
                        "INSERT INTO membership_roles (id, clinic_id, membership_id, role_id)"
                        " VALUES (:id, :cid, :mid, :rid)"
                    ),
                    {
                        "id": generate_uuid7(),
                        "cid": clinic_c,
                        "mid": mid,
                        "rid": ROLES_BY_CODE["clinic_owner"].id,
                    },
                )
        assert await _count_active_owners() == 2

        # Case 2: Mutual suspension (Owner 1 suspends Owner 2 while Owner 2 suspends Owner 1).
        # Winner suspends loser; serialized loser re-checks live caller status and is rejected.
        res_2 = await _run_serialized_race(
            tenant_repo.update_clinic_member(
                tenant=tenant_1,
                membership_id=mem_2,
                status="suspended",
                role_codes=None,
                suspension_reason="Mutual suspend race A",
                request_id="pg16-race-2a",
            ),
            tenant_repo.update_clinic_member(
                tenant=tenant_2,
                membership_id=mem_1,
                status="suspended",
                role_codes=None,
                suspension_reason="Mutual suspend race B",
                request_id="pg16-race-2b",
            ),
        )
        ok_2 = [r for r in res_2 if isinstance(r, ClinicMemberRecord)]
        err_2 = [r for r in res_2 if isinstance(r, BaseException)]
        assert len(ok_2) == 1
        assert len(err_2) == 1
        assert isinstance(err_2[0], ProblemError)
        assert err_2[0].status_code == 403
        assert err_2[0].code == "CLINIC_MEMBERSHIP_REQUIRED"
        assert await _count_active_owners() == 1
    finally:
        async with admin_engine.begin() as conn:
            await conn.execute(
                text(
                    "UPDATE user_security_settings SET active_clinic_id = NULL"
                    " WHERE user_id IN (:u1, :u2)"
                ),
                {"u1": owner_1, "u2": owner_2},
            )
            await conn.execute(
                text("DELETE FROM membership_roles WHERE clinic_id = :cid"),
                {"cid": clinic_c},
            )
            await conn.execute(
                text("DELETE FROM clinic_memberships WHERE clinic_id = :cid"),
                {"cid": clinic_c},
            )
            await conn.execute(
                text("DELETE FROM clinics WHERE id = :cid"),
                {"cid": clinic_c},
            )
            await conn.execute(
                text("DELETE FROM user_security_settings WHERE user_id IN (:u1, :u2)"),
                {"u1": owner_1, "u2": owner_2},
            )
            await conn.execute(
                text("DELETE FROM user_profiles WHERE user_id IN (:u1, :u2)"),
                {"u1": owner_1, "u2": owner_2},
            )
            await conn.execute(
                text("DELETE FROM users WHERE id IN (:u1, :u2)"),
                {"u1": owner_1, "u2": owner_2},
            )
        await admin_engine.dispose()
        await app_engine.dispose()
