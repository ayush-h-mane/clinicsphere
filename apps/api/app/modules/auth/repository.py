"""Domain A Identity & Security Settings Repository (PG 16 RLS-aware + atomic ADR-03 CAS).

All PostgreSQL operations run inside an explicit transaction after binding `auth_discovery`
transaction-local RLS GUCs via `bind_tenant_context(...)`.

Owner-modified ADR-03 concurrency & membership safety:
- `commit_active_clinic_switch` serializes concurrent switches per user via `SELECT ... FOR UPDATE`,
  verifies active account status and active clinic membership INSIDE the locked transaction, and
  enforces compare-and-swap on `expected_version == active_clinic_session_version`.
- `verify_or_rollback_post_switch` re-verifies active clinic membership after the GoTrue network
  round-trip before FastAPI mints a session binding token; if membership was suspended mid-switch,
  it clears `active_clinic_id` and advances `active_clinic_session_version` fail-closed.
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


class RepositoryAccountInactiveError(Exception):
    """Raised when user account is missing or not active inside an atomic transaction."""


class RepositoryMembershipRequiredError(Exception):
    """Raised when caller lacks active membership in the target clinic."""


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
        """Fail-closed until Phase 2 Migration 0002 introduces `clinic_memberships`."""
        _ = (session, user_id, clinic_id)
        return False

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
        """Fail-closed until Phase 2 Migration 0002 introduces `clinic_memberships`."""
        _ = (user_id, clinic_id, request_id)
        return False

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
                    # Membership suspended during GoTrue network call -> persist fail-closed
                    # active_clinic_id = NULL and bump version BEFORE raising outside begin().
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
