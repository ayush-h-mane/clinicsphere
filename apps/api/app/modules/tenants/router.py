"""Phase 2 Focused Clinic & Membership Foundation Router (`/api/v1/clinics/{clinic_id}/*`)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Path, Request

from app.modules.auth.dependencies import TenantPrincipal
from app.modules.rbac.dependencies import require_clinic_permission
from app.modules.tenants.schemas import (
    ClinicMemberResponse,
    ClinicMembersListResponse,
    ClinicProfileResponse,
    UpdateClinicMemberRequest,
)
from app.modules.tenants.service import TenantService

router = APIRouter(tags=["tenants"])


def get_tenant_service(request: Request) -> TenantService:
    return request.app.state.tenant_service


@router.get(
    "/api/v1/clinics/{clinic_id}/profile",
    response_model=ClinicProfileResponse,
)
async def get_clinic_profile(
    request: Request,
    tenant: TenantPrincipal = Depends(require_clinic_permission("clinic:profile:read")),
    service: TenantService = Depends(get_tenant_service),
) -> ClinicProfileResponse:
    return await service.get_clinic_profile(
        tenant=tenant,
        request_id=getattr(request.state, "request_id", ""),
    )


@router.get(
    "/api/v1/clinics/{clinic_id}/members",
    response_model=ClinicMembersListResponse,
)
async def list_clinic_members(
    request: Request,
    tenant: TenantPrincipal = Depends(require_clinic_permission("staff:members:read")),
    service: TenantService = Depends(get_tenant_service),
) -> ClinicMembersListResponse:
    return await service.list_clinic_members(
        tenant=tenant,
        request_id=getattr(request.state, "request_id", ""),
    )


@router.patch(
    "/api/v1/clinics/{clinic_id}/members/{membership_id}",
    response_model=ClinicMemberResponse,
)
async def update_clinic_member(
    payload: UpdateClinicMemberRequest,
    request: Request,
    membership_id: uuid.UUID = Path(...),
    tenant: TenantPrincipal = Depends(require_clinic_permission("staff:members:manage")),
    service: TenantService = Depends(get_tenant_service),
) -> ClinicMemberResponse:
    return await service.update_clinic_member(
        tenant=tenant,
        membership_id=membership_id,
        payload=payload,
        request_id=getattr(request.state, "request_id", ""),
    )
