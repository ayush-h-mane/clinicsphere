"""Phase 2 Tenant & Membership Foundation Service."""

from __future__ import annotations

import uuid
from typing import Literal

from app.core.errors import ProblemError
from app.core.logging import get_logger
from app.modules.auth.dependencies import TenantPrincipal
from app.modules.tenants.repository import ClinicMemberRecord, TenantRepository
from app.modules.tenants.schemas import (
    ClinicMemberResponse,
    ClinicMembersListResponse,
    ClinicProfileResponse,
    UpdateClinicMemberRequest,
)

logger = get_logger(__name__)


def _coerce_locale(value: str) -> Literal["en", "kn"]:
    return "kn" if value == "kn" else "en"


def _coerce_member_status(value: str) -> Literal["active", "suspended", "revoked"]:
    if value == "suspended":
        return "suspended"
    if value == "revoked":
        return "revoked"
    return "active"


def _to_member_response(rec: ClinicMemberRecord) -> ClinicMemberResponse:
    return ClinicMemberResponse(
        membership_id=rec.membership_id,
        clinic_id=rec.clinic_id,
        user_id=rec.user_id,
        email=rec.email,
        full_name=rec.full_name,
        status=_coerce_member_status(rec.status),
        auth_version=rec.auth_version,
        access_revoked_at=rec.access_revoked_at,
        joined_at=rec.joined_at,
        suspended_at=rec.suspended_at,
        suspension_reason=rec.suspension_reason,
        roles=list(rec.role_codes),
    )


class TenantService:
    def __init__(self, *, repository: TenantRepository) -> None:
        self.repository = repository

    async def get_clinic_profile(
        self, *, tenant: TenantPrincipal, request_id: str
    ) -> ClinicProfileResponse:
        rec = await self.repository.get_clinic_profile(tenant=tenant, request_id=request_id)
        if rec is None:
            raise ProblemError(
                status_code=404,
                code="CLINIC_NOT_FOUND",
                title="Clinic not found",
                detail="The requested clinic could not be found.",
            )
        return ClinicProfileResponse(
            id=rec.id,
            slug=rec.slug,
            clinic_code=rec.clinic_code,
            name=rec.name,
            legal_name=rec.legal_name,
            city=rec.city,
            state=rec.state,
            timezone=rec.timezone,
            default_locale=_coerce_locale(rec.default_locale),
            status=rec.status,
            dpa_accepted_at=rec.dpa_accepted_at,
            dpa_version=rec.dpa_version,
        )

    async def list_clinic_members(
        self, *, tenant: TenantPrincipal, request_id: str
    ) -> ClinicMembersListResponse:
        members = await self.repository.list_clinic_members(
            tenant=tenant, request_id=request_id
        )
        return ClinicMembersListResponse(
            clinic_id=tenant.clinic_id,
            items=[_to_member_response(m) for m in members],
        )

    async def update_clinic_member(
        self,
        *,
        tenant: TenantPrincipal,
        membership_id: uuid.UUID,
        payload: UpdateClinicMemberRequest,
        request_id: str,
    ) -> ClinicMemberResponse:
        updated = await self.repository.update_clinic_member(
            tenant=tenant,
            membership_id=membership_id,
            status=payload.status,
            role_codes=payload.role_codes,
            suspension_reason=payload.suspension_reason,
            request_id=request_id,
        )
        logger.info(
            "clinic_membership_updated",
            clinic_id=str(tenant.clinic_id),
            membership_id=str(updated.membership_id),
            status=updated.status,
            auth_version=updated.auth_version,
            actor_user_id=str(tenant.user_id),
        )
        return _to_member_response(updated)
