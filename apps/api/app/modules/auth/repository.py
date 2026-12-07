"""Domain A & Phase 2 Live Membership Repository (PG 16 RLS-aware + atomic ADR-03 CAS).

All PostgreSQL operations run inside an explicit transaction after binding `auth_discovery`
transaction-local RLS GUCs via `bind_tenant_context(...)`.

Phase 2 upgrade:
- Replaces the Phase 1 fail-closed membership stub with live PostgreSQL 16 queries against
  `clinics`, `clinic_memberships`, `membership_roles`, and `roles` under `auth_discovery` RLS.
- `commit_active_clinic_switch` serializes concurrent switches per user via `SELECT ... FOR UPDATE`,
  verifies active account status and live active clinic/membership inside the locked transaction,
  and enforces compare-and-swap on `active_clinic_session_version`.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.db.tenant_context import TenantContext, bind_tenant_context
from app.modules.auth.models import User, UserProfile, UserSecuritySettings
from app.modules.rbac.models import MembershipRole, Role
from app.modules.tenants.models import Clinic, ClinicMembership


class RepositoryAccountInactiveError(Exception):
    """Raised when user account is missing or not active inside an atomic transaction."""


class RepositoryMembershipRequiredError(Exception):
    """Raised when caller lacks active membership in an active target clinic."""


class RepositoryConcurrentSwitchError(Exception):
    """Raised when expected `active_clinic_session_version` was superseded concurrently."""


@dataclass(slots=True)
class AuthUserState:
    user_id: uuid.UUID
    email: str
    status: str
    is_platform_admin: bool
    full_name: str
    preferred_locale: str
    timezone: str
    avatar_storage_path: str | None
    mfa_enforced_by_role: bool
    mfa_last_verified_at: datetime | None
    sessions_revoked_before: datetime | None
    active_clinic_id: uuid.UUID | None
    active_clinic_session_version: int
    active_clinic_switched_at: datetime | None
    idle_timeout_minutes: int


@dataclass(frozen=True, slots=True)
class UserClinicMembershipSummary:
    membership_id: uuid.UUID
    clinic_id: uuid.UUID
    clinic_slug: str
    clinic_code: str
    clinic_name: str
    clinic_status: str
    membership_status: str
    auth_version: int
    role_codes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ActiveClinicMembershipContext:
    clinic_id: uuid.UUID
    clinic_slug: str
    clinic_code: str
    clinic_name: str
    clinic_status: str
    membership_id: uuid.UUID
    membership_status: str
    auth_version: int
    role_codes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ClinicSwitchCommitResult:
    state: AuthUserState
    switched: bool


class AuthRepository(Protocol):
    async def get_user_state(
        self, *, user_id: uuid.UUID, request_id: str
    ) -> AuthUserState | None: ...

    async def is_active_member_of_clinic(
        self, *, user_id: uuid.UUID, clinic_id: uuid.UUID, request_id: str
    ) -> bool: ...

    async def list_user_memberships(
        self, *, user_id: uuid.UUID, request_id: str
    ) -> list[UserClinicMembershipSummary]: ...

    async def get_clinic_membership_context(
        self, *, user_id: uuid.UUID, clinic_id: uuid.UUID, request_id: str
    ) -> ActiveClinicMembershipContext | None: ...

    async def set_sessions_revoked_before(
        self,
        *,
        user_id: uuid.UUID,
        revoked_at: datetime,
        request_id: str,
        bump_clinic_session_version: bool = True,
    ) -> AuthUserState | None: ...

    async def mark_mfa_verified(
        self, *, user_id: uuid.UUID, verified_at: datetime, request_id: str
    ) -> None: ...

    async def commit_active_clinic_switch(
        self,
        *,
        user_id: uuid.UUID,
        target_clinic_id: uuid.UUID,
        expected_version: int,
        switched_at: datetime,
        request_id: str,
    ) -> ClinicSwitchCommitResult: ...

    async def verify_or_rollback_post_switch(
        self,
        *,
        user_id: uuid.UUID,
        target_clinic_id: uuid.UUID,
        committed_version: int,
        request_id: str,
    ) -> AuthUserState: ...

    async def update_profile(
        self,
        *,
        user_id: uuid.UUID,
        full_name: str | None,
        preferred_locale: str | None,
        timezone: str | None,
        request_id: str,
    ) -> AuthUserState: ...


class SqlAlchemyAuthRepository:
    """PostgreSQL 16 async repository using `auth_discovery` RLS contour."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    @staticmethod
    def _to_state(
        user: User, profile: UserProfile, security: UserSecuritySettings
    ) -> AuthUserState:
        return AuthUserState(
            user_id=user.id,
            email=user.email,
            status=user.status,
            is_platform_admin=user.is_platform_admin,
            full_name=profile.full_name,
            preferred_locale=profile.preferred_locale,
            timezone=profile.timezone,
            avatar_storage_path=profile.avatar_storage_path,
            mfa_enforced_by_role=security.mfa_enforced_by_role,
            mfa_last_verified_at=security.mfa_last_verified_at,
            sessions_revoked_before=security.sessions_revoked_before,
            active_clinic_id=security.active_clinic_id,
            active_clinic_session_version=security.active_clinic_session_version,
            active_clinic_switched_at=security.active_clinic_switched_at,
            idle_timeout_minutes=security.idle_timeout_minutes,
        )

    async def _load_entities(
        self, session: AsyncSession, user_id: uuid.UUID, *, for_update_security: bool = False
    ) -> tuple[User, UserProfile, UserSecuritySettings] | None:
        sec_stmt = select(UserSecuritySettings).where(UserSecuritySettings.user_id == user_id)
        if for_update_security:
            sec_stmt = sec_stmt.with_for_update()
        security = (await session.execute(sec_stmt)).scalar_one_or_none()
        if security is None:
            return None
        user = (await session.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
        profile = (
            await session.execute(select(UserProfile).where(UserProfile.user_id == user_id))
        ).scalar_one_or_none()
        if user is None or profile is None:
            return None
        return user, profile, security

    async def _is_active_member_in_tx(
        self, session: AsyncSession, user_id: uuid.UUID, clinic_id: uuid.UUID
    ) -> bool:
        """Live Phase 2 check: both clinic and membership MUST be `'active'`."""
        stmt = (
            select(ClinicMembership.id)
            .join(Clinic, Clinic.id == ClinicMembership.clinic_id)
            .where(
                ClinicMembership.clinic_id == clinic_id,
                ClinicMembership.user_id == user_id,
                ClinicMembership.status == "active",
                Clinic.status == "active",
            )
        )
        return (await session.execute(stmt)).scalar_one_or_none() is not None

    async def get_user_state(
        self, *, user_id: uuid.UUID, request_id: str
    ) -> AuthUserState | None:
        async with self._session_factory() as session:
            async with session.begin():
                await bind_tenant_context(
                    session,
                    TenantContext(
                        contour="auth_discovery",
                        user_id=user_id,
                        request_id=request_id,
                    ),
                )
                loaded = await self._load_entities(session, user_id)
                if loaded is None:
                    return None
                return self._to_state(*loaded)

    async def is_active_member_of_clinic(
        self, *, user_id: uuid.UUID, clinic_id: uuid.UUID, request_id: str
    ) -> bool:
        async with self._session_factory() as session:
            async with session.begin():
                await bind_tenant_context(
                    session,
                    TenantContext(
                        contour="auth_discovery",
                        user_id=user_id,
                        request_id=request_id,
                    ),
                )
                return await self._is_active_member_in_tx(session, user_id, clinic_id)

    async def list_user_memberships(
        self, *, user_id: uuid.UUID, request_id: str
    ) -> list[UserClinicMembershipSummary]:
        async with self._session_factory() as session:
            async with session.begin():
                await bind_tenant_context(
                    session,
                    TenantContext(
                        contour="auth_discovery",
                        user_id=user_id,
                        request_id=request_id,
                    ),
                )
                mem_rows = (
                    await session.execute(
                        select(ClinicMembership, Clinic)
                        .join(Clinic, Clinic.id == ClinicMembership.clinic_id)
                        .where(ClinicMembership.user_id == user_id)
                        .order_by(Clinic.name.asc())
                    )
                ).all()
                if not mem_rows:
                    return []

                mem_ids = [cm.id for cm, _ in mem_rows]
                role_rows = (
                    await session.execute(
                        select(MembershipRole.membership_id, Role.code)
                        .join(Role, Role.id == MembershipRole.role_id)
                        .where(MembershipRole.membership_id.in_(mem_ids))
                        .order_by(Role.code.asc())
                    )
                ).all()
                roles_by_mem: dict[uuid.UUID, list[str]] = {}
                for mid, code in role_rows:
                    roles_by_mem.setdefault(mid, []).append(code)

                return [
                    UserClinicMembershipSummary(
                        membership_id=cm.id,
                        clinic_id=clinic.id,
                        clinic_slug=clinic.slug,
                        clinic_code=clinic.clinic_code,
                        clinic_name=clinic.name,
                        clinic_status=clinic.status,
                        membership_status=cm.status,
                        auth_version=cm.auth_version,
                        role_codes=tuple(roles_by_mem.get(cm.id, ())),
                    )
                    for cm, clinic in mem_rows
                ]

    async def get_clinic_membership_context(
        self, *, user_id: uuid.UUID, clinic_id: uuid.UUID, request_id: str
    ) -> ActiveClinicMembershipContext | None:
        async with self._session_factory() as session:
            async with session.begin():
                await bind_tenant_context(
                    session,
                    TenantContext(
                        contour="auth_discovery",
                        user_id=user_id,
                        request_id=request_id,
                    ),
                )
                row = (
                    await session.execute(
                        select(ClinicMembership, Clinic)
                        .join(Clinic, Clinic.id == ClinicMembership.clinic_id)
                        .where(
                            ClinicMembership.user_id == user_id,
                            ClinicMembership.clinic_id == clinic_id,
                        )
                    )
                ).one_or_none()
                if row is None:
                    return None
                cm, clinic = row
                role_codes = tuple(
                    (
                        await session.execute(
                            select(Role.code)
                            .join(MembershipRole, MembershipRole.role_id == Role.id)
                            .where(
                                MembershipRole.clinic_id == clinic_id,
                                MembershipRole.membership_id == cm.id,
                            )
                            .order_by(Role.code.asc())
                        )
                    )
                    .scalars()
                    .all()
                )
                return ActiveClinicMembershipContext(
                    clinic_id=clinic.id,
                    clinic_slug=clinic.slug,
                    clinic_code=clinic.clinic_code,
                    clinic_name=clinic.name,
                    clinic_status=clinic.status,
                    membership_id=cm.id,
                    membership_status=cm.status,
                    auth_version=cm.auth_version,
                    role_codes=role_codes,
                )

    async def set_sessions_revoked_before(
        self,
        *,
        user_id: uuid.UUID,
        revoked_at: datetime,
        request_id: str,
        bump_clinic_session_version: bool = True,
    ) -> AuthUserState | None:
        async with self._session_factory() as session:
            async with session.begin():
                await bind_tenant_context(
                    session,
                    TenantContext(
                        contour="auth_discovery",
                        user_id=user_id,
                        request_id=request_id,
                    ),
                )
                loaded = await self._load_entities(session, user_id, for_update_security=True)
                if loaded is None:
                    return None
                user, profile, sec = loaded
                sec.sessions_revoked_before = revoked_at
                if bump_clinic_session_version:
                    sec.active_clinic_session_version += 1
                sec.updated_at = datetime.now(UTC)
                return self._to_state(user, profile, sec)

    async def mark_mfa_verified(
        self, *, user_id: uuid.UUID, verified_at: datetime, request_id: str
    ) -> None:
        async with self._session_factory() as session:
            async with session.begin():
                await bind_tenant_context(
                    session,
                    TenantContext(
                        contour="auth_discovery",
                        user_id=user_id,
                        request_id=request_id,
                    ),
                )
                sec = (
                    await session.execute(
                        select(UserSecuritySettings)
                        .where(UserSecuritySettings.user_id == user_id)
                        .with_for_update()
                    )
                ).scalar_one_or_none()
                if sec is not None:
                    sec.mfa_last_verified_at = verified_at
                    sec.updated_at = datetime.now(UTC)

    async def commit_active_clinic_switch(
        self,
        *,
        user_id: uuid.UUID,
        target_clinic_id: uuid.UUID,
        expected_version: int,
        switched_at: datetime,
        request_id: str,
    ) -> ClinicSwitchCommitResult:
        async with self._session_factory() as session:
            async with session.begin():
                await bind_tenant_context(
                    session,
                    TenantContext(
                        contour="auth_discovery",
                        user_id=user_id,
                        request_id=request_id,
                    ),
                )
                loaded = await self._load_entities(session, user_id, for_update_security=True)
                if loaded is None:
                    raise RepositoryAccountInactiveError("User not found.")
                user, profile, security = loaded
                if user.status != "active":
                    raise RepositoryAccountInactiveError("Account is not active.")
                if security.active_clinic_session_version != expected_version:
                    raise RepositoryConcurrentSwitchError("Clinic session version superseded.")
                if not await self._is_active_member_in_tx(session, user_id, target_clinic_id):
                    raise RepositoryMembershipRequiredError("Target clinic membership inactive.")

                if security.active_clinic_id == target_clinic_id:
                    return ClinicSwitchCommitResult(
                        state=self._to_state(user, profile, security),
                        switched=False,
                    )

                security.active_clinic_id = target_clinic_id
                security.active_clinic_session_version = expected_version + 1
                security.active_clinic_switched_at = switched_at
                security.updated_at = switched_at
                return ClinicSwitchCommitResult(
                    state=self._to_state(user, profile, security),
                    switched=True,
                )

    async def verify_or_rollback_post_switch(
        self,
        *,
        user_id: uuid.UUID,
        target_clinic_id: uuid.UUID,
        committed_version: int,
        request_id: str,
    ) -> AuthUserState:
        suspended_mid_switch = False
        result_state: AuthUserState | None = None
        async with self._session_factory() as session:
            async with session.begin():
                await bind_tenant_context(
                    session,
                    TenantContext(
                        contour="auth_discovery",
                        user_id=user_id,
                        request_id=request_id,
                    ),
                )
                loaded = await self._load_entities(session, user_id, for_update_security=True)
                if loaded is None:
                    raise RepositoryAccountInactiveError("User not found.")
                user, profile, security = loaded
                if user.status != "active":
                    raise RepositoryAccountInactiveError("Account is not active.")
                if (
                    security.active_clinic_session_version != committed_version
                    or security.active_clinic_id != target_clinic_id
                ):
                    raise RepositoryConcurrentSwitchError("Clinic switch superseded mid-flight.")

                if not await self._is_active_member_in_tx(session, user_id, target_clinic_id):
                    security.active_clinic_id = None
                    security.active_clinic_session_version += 1
                    security.updated_at = datetime.now(UTC)
                    suspended_mid_switch = True
                else:
                    result_state = self._to_state(user, profile, security)

        if suspended_mid_switch:
            raise RepositoryMembershipRequiredError(
                "Clinic membership was suspended during switch."
            )
        assert result_state is not None
        return result_state

    async def update_profile(
        self,
        *,
        user_id: uuid.UUID,
        full_name: str | None,
        preferred_locale: str | None,
        timezone: str | None,
        request_id: str,
    ) -> AuthUserState:
        async with self._session_factory() as session:
            async with session.begin():
                await bind_tenant_context(
                    session,
                    TenantContext(
                        contour="auth_discovery",
                        user_id=user_id,
                        request_id=request_id,
                    ),
                )
                loaded = await self._load_entities(session, user_id)
                if loaded is None:
                    raise RepositoryAccountInactiveError("User profile record not found.")
                user, profile, security = loaded
                if full_name is not None:
                    profile.full_name = full_name.strip()
                if preferred_locale is not None:
                    profile.preferred_locale = preferred_locale
                if timezone is not None:
                    profile.timezone = timezone.strip()
                profile.updated_at = datetime.now(UTC)
                return self._to_state(user, profile, security)
