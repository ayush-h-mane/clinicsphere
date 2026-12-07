"""Phase 2 Tenant & Membership Repository (`tenant_staff` FORCE RLS contour)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.db.tenant_context import TenantContext, bind_tenant_context
from app.core.errors import ProblemError
from app.core.uuid7 import generate_uuid7
from app.modules.auth.dependencies import TenantPrincipal
from app.modules.auth.models import User, UserProfile
from app.modules.rbac.catalog import ROLES_BY_CODE, resolve_permissions_for_roles
from app.modules.rbac.models import MembershipRole, Role
from app.modules.tenants.models import Clinic, ClinicMembership


def clinic_owner_mutation_lock_key(clinic_id: uuid.UUID) -> str:
    """Deterministic per-clinic advisory-lock key serializing membership/owner mutations."""
    return f"clinic_owner_mutation:{clinic_id}"


@dataclass(frozen=True, slots=True)
class ClinicProfileRecord:
    id: uuid.UUID
    slug: str
    clinic_code: str
    name: str
    legal_name: str | None
    city: str
    state: str
    timezone: str
    default_locale: str
    status: str
    dpa_accepted_at: datetime | None
    dpa_version: str | None


@dataclass(frozen=True, slots=True)
class ClinicMemberRecord:
    membership_id: uuid.UUID
    clinic_id: uuid.UUID
    user_id: uuid.UUID
    email: str
    full_name: str
    status: str
    auth_version: int
    access_revoked_at: datetime | None
    joined_at: datetime
    suspended_at: datetime | None
    suspension_reason: str | None
    role_codes: tuple[str, ...]


class TenantRepository(Protocol):
    async def get_clinic_profile(
        self, *, tenant: TenantPrincipal, request_id: str
    ) -> ClinicProfileRecord | None: ...

    async def list_clinic_members(
        self, *, tenant: TenantPrincipal, request_id: str
    ) -> list[ClinicMemberRecord]: ...

    async def update_clinic_member(
        self,
        *,
        tenant: TenantPrincipal,
        membership_id: uuid.UUID,
        status: str | None,
        role_codes: list[str] | None,
        suspension_reason: str | None,
        request_id: str,
    ) -> ClinicMemberRecord: ...


class SqlAlchemyTenantRepository:
    """PostgreSQL 16 async repository running strictly inside `tenant_staff` FORCE RLS."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def _bind_staff(
        self, session: AsyncSession, tenant: TenantPrincipal, request_id: str
    ) -> None:
        await bind_tenant_context(
            session,
            TenantContext(
                contour="tenant_staff",
                user_id=tenant.user_id,
                clinic_id=tenant.clinic_id,
                roles=tenant.role_codes,
                request_id=request_id,
            ),
        )

    async def get_clinic_profile(
        self, *, tenant: TenantPrincipal, request_id: str
    ) -> ClinicProfileRecord | None:
        async with self._session_factory() as session:
            async with session.begin():
                await self._bind_staff(session, tenant, request_id)
                clinic = (
                    await session.execute(select(Clinic).where(Clinic.id == tenant.clinic_id))
                ).scalar_one_or_none()
                if clinic is None:
                    return None
                return ClinicProfileRecord(
                    id=clinic.id,
                    slug=clinic.slug,
                    clinic_code=clinic.clinic_code,
                    name=clinic.name,
                    legal_name=clinic.legal_name,
                    city=clinic.city,
                    state=clinic.state,
                    timezone=clinic.timezone,
                    default_locale=clinic.default_locale,
                    status=clinic.status,
                    dpa_accepted_at=clinic.dpa_accepted_at,
                    dpa_version=clinic.dpa_version,
                )

    async def list_clinic_members(
        self, *, tenant: TenantPrincipal, request_id: str
    ) -> list[ClinicMemberRecord]:
        async with self._session_factory() as session:
            async with session.begin():
                await self._bind_staff(session, tenant, request_id)
                rows = (
                    await session.execute(
                        select(ClinicMembership, User, UserProfile)
                        .join(User, User.id == ClinicMembership.user_id)
                        .join(UserProfile, UserProfile.user_id == User.id)
                        .where(ClinicMembership.clinic_id == tenant.clinic_id)
                        .order_by(UserProfile.full_name.asc(), ClinicMembership.joined_at.asc())
                    )
                ).all()
                if not rows:
                    return []

                mem_ids = [cm.id for cm, _, _ in rows]
                role_rows = (
                    await session.execute(
                        select(MembershipRole.membership_id, Role.code)
                        .join(Role, Role.id == MembershipRole.role_id)
                        .where(
                            MembershipRole.clinic_id == tenant.clinic_id,
                            MembershipRole.membership_id.in_(mem_ids),
                        )
                        .order_by(Role.code.asc())
                    )
                ).all()
                roles_by_mem: dict[uuid.UUID, list[str]] = {}
                for mid, code in role_rows:
                    roles_by_mem.setdefault(mid, []).append(code)

                return [
                    ClinicMemberRecord(
                        membership_id=cm.id,
                        clinic_id=cm.clinic_id,
                        user_id=user.id,
                        email=user.email,
                        full_name=profile.full_name,
                        status=cm.status,
                        auth_version=cm.auth_version,
                        access_revoked_at=cm.access_revoked_at,
                        joined_at=cm.joined_at,
                        suspended_at=cm.suspended_at,
                        suspension_reason=cm.suspension_reason,
                        role_codes=tuple(roles_by_mem.get(cm.id, ())),
                    )
                    for cm, user, profile in rows
                ]

    async def update_clinic_member(
        self,
        *,
        tenant: TenantPrincipal,
        membership_id: uuid.UUID,
        status: str | None,
        role_codes: list[str] | None,
        suspension_reason: str | None,
        request_id: str,
    ) -> ClinicMemberRecord:
        async with self._session_factory() as session:
            async with session.begin():
                await self._bind_staff(session, tenant, request_id)
                # Serialize all membership/owner mutations per clinic inside this transaction
                # BEFORE reading any membership or role rows. `pg_advisory_xact_lock` releases
                # automatically on COMMIT/ROLLBACK (Supavisor transaction-pool safe) and prevents
                # concurrent transactions from removing or suspending the final active owner.
                await session.execute(
                    text(
                        "SELECT pg_advisory_xact_lock("
                        "hashtextextended(CAST(:lock_key AS text), 0))"
                    ),
                    {"lock_key": clinic_owner_mutation_lock_key(tenant.clinic_id)},
                )

                # Re-verify caller's live membership status & roles INSIDE the per-clinic lock so
                # a concurrently suspended or demoted caller cannot mutate another member.
                caller_membership_id = tenant.clinic_ctx.membership_id
                caller_status = (
                    await session.execute(
                        select(ClinicMembership.status).where(
                            ClinicMembership.clinic_id == tenant.clinic_id,
                            ClinicMembership.id == caller_membership_id,
                        )
                    )
                ).scalar_one_or_none()
                if caller_status != "active":
                    raise ProblemError(
                        status_code=403,
                        code="CLINIC_MEMBERSHIP_REQUIRED",
                        title="Active clinic membership required",
                        detail="Your membership in this clinic is no longer active.",
                    )
                caller_roles = tuple(
                    (
                        await session.execute(
                            select(Role.code)
                            .join(MembershipRole, MembershipRole.role_id == Role.id)
                            .where(
                                MembershipRole.clinic_id == tenant.clinic_id,
                                MembershipRole.membership_id == caller_membership_id,
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                if "staff:members:manage" not in resolve_permissions_for_roles(caller_roles):
                    raise ProblemError(
                        status_code=403,
                        code="INSUFFICIENT_PERMISSION",
                        title="Insufficient permissions",
                        detail="Missing required clinic permission 'staff:members:manage'.",
                    )

                cm = (
                    await session.execute(
                        select(ClinicMembership)
                        .where(
                            ClinicMembership.clinic_id == tenant.clinic_id,
                            ClinicMembership.id == membership_id,
                        )
                        .with_for_update()
                    )
                ).scalar_one_or_none()
                if cm is None:
                    raise ProblemError(
                        status_code=404,
                        code="MEMBER_NOT_FOUND",
                        title="Member not found",
                        detail="No clinic membership matches the requested ID in this clinic.",
                    )

                current_roles = set(
                    (
                        await session.execute(
                            select(Role.code)
                            .join(MembershipRole, MembershipRole.role_id == Role.id)
                            .where(
                                MembershipRole.clinic_id == tenant.clinic_id,
                                MembershipRole.membership_id == cm.id,
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                target_roles = set(role_codes) if role_codes is not None else set(current_roles)
                target_status = status if status is not None else cm.status
                caller_is_owner = "clinic_owner" in caller_roles

                # P-25 invariant: Clinic Admin cannot touch a Clinic Owner or grant Clinic Owner
                if not caller_is_owner and (
                    "clinic_owner" in current_roles or "clinic_owner" in target_roles
                ):
                    raise ProblemError(
                        status_code=403,
                        code="OWNER_ROLE_PROTECTED",
                        title="Clinic owner role protected",
                        detail="Only a clinic owner can modify or assign clinic owner memberships.",
                    )

                # Never allow removing or suspending the final active clinic_owner
                was_active_owner = cm.status == "active" and "clinic_owner" in current_roles
                remains_active_owner = (
                    target_status == "active" and "clinic_owner" in target_roles
                )
                if was_active_owner and not remains_active_owner:
                    owner_role_id = ROLES_BY_CODE["clinic_owner"].id
                    other_active_owners = int(
                        (
                            await session.execute(
                                select(func.count(ClinicMembership.id))
                                .join(
                                    MembershipRole,
                                    (MembershipRole.clinic_id == ClinicMembership.clinic_id)
                                    & (MembershipRole.membership_id == ClinicMembership.id),
                                )
                                .where(
                                    ClinicMembership.clinic_id == tenant.clinic_id,
                                    ClinicMembership.status == "active",
                                    ClinicMembership.id != cm.id,
                                    MembershipRole.role_id == owner_role_id,
                                )
                            )
                        ).scalar_one()
                    )
                    if other_active_owners < 1:
                        raise ProblemError(
                            status_code=409,
                            code="LAST_CLINIC_OWNER_PROTECTED",
                            title="Cannot remove last clinic owner",
                            detail="Assign another active clinic owner before modifying this one.",
                        )

                now = datetime.now(UTC)
                if status is not None:
                    cm.status = status
                    if status in {"suspended", "revoked"}:
                        cm.access_revoked_at = now
                        cm.suspended_at = now
                        cm.suspended_by_user_id = tenant.user_id
                        cm.suspension_reason = (
                            suspension_reason.strip() if suspension_reason else None
                        )
                    elif status == "active":
                        cm.suspended_at = None
                        cm.suspended_by_user_id = None
                        cm.suspension_reason = None

                if role_codes is not None:
                    to_remove = current_roles - target_roles
                    to_add = target_roles - current_roles
                    if to_remove:
                        remove_ids = [ROLES_BY_CODE[c].id for c in to_remove]
                        await session.execute(
                            delete(MembershipRole).where(
                                MembershipRole.clinic_id == tenant.clinic_id,
                                MembershipRole.membership_id == cm.id,
                                MembershipRole.role_id.in_(remove_ids),
                            )
                        )
                    for code in sorted(to_add):
                        session.add(
                            MembershipRole(
                                id=generate_uuid7(),
                                clinic_id=tenant.clinic_id,
                                membership_id=cm.id,
                                role_id=ROLES_BY_CODE[code].id,
                                assigned_by_user_id=tenant.user_id,
                                assigned_at=now,
                            )
                        )

                # Clinic-scoped auth_version bump (NEVER mutates global sessions_revoked_before!)
                cm.auth_version += 1
                cm.updated_at = now

                user = (
                    await session.execute(select(User).where(User.id == cm.user_id))
                ).scalar_one()
                profile = (
                    await session.execute(
                        select(UserProfile).where(UserProfile.user_id == cm.user_id)
                    )
                ).scalar_one()

                return ClinicMemberRecord(
                    membership_id=cm.id,
                    clinic_id=cm.clinic_id,
                    user_id=user.id,
                    email=user.email,
                    full_name=profile.full_name,
                    status=cm.status,
                    auth_version=cm.auth_version,
                    access_revoked_at=cm.access_revoked_at,
                    joined_at=cm.joined_at,
                    suspended_at=cm.suspended_at,
                    suspension_reason=cm.suspension_reason,
                    role_codes=tuple(sorted(target_roles)),
                )
