"""Phase 1 Auth Proxy & Modified ADR-03 API Router (`/api/v1/auth/*` + clinic session check)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Path, Request, Response, status

from app.modules.auth.dependencies import (
    AuthenticatedPrincipal,
    TenantPrincipal,
    get_current_principal,
    require_active_clinic_access,
    validate_cookie_origin,
)
from app.modules.auth.schemas import (
    ActiveClinicSwitchResponse,
    AuthMeResponse,
    AuthTokenResponse,
    ChangePasswordRequest,
    ClinicSessionCheckResponse,
    ForgotPasswordRequest,
    LoginRequest,
    MessageResponse,
    MfaChallengeRequest,
    MfaChallengeResponse,
    MfaEnrollRequest,
    MfaEnrollResponse,
    MfaStatusResponse,
    MfaVerifyRequest,
    ResetPasswordRequest,
    SwitchActiveClinicRequest,
    UpdateProfileRequest,
)
from app.modules.auth.service import AuthService

router = APIRouter(tags=["auth"])


def get_auth_service(request: Request) -> AuthService:
    return request.app.state.auth_service


@router.post("/api/v1/auth/login", response_model=AuthTokenResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    service: AuthService = Depends(get_auth_service),
) -> AuthTokenResponse:
    return await service.login(
        email=str(payload.email),
        password=payload.password,
        client_ip=getattr(request.state, "client_ip", "unknown"),
        request_id=getattr(request.state, "request_id", ""),
        response=response,
    )


@router.post(
    "/api/v1/auth/refresh",
    response_model=AuthTokenResponse,
    dependencies=[Depends(validate_cookie_origin)],
)
async def refresh_session(
    request: Request,
    response: Response,
    service: AuthService = Depends(get_auth_service),
) -> AuthTokenResponse:
    cookie_name = request.app.state.settings.refresh_cookie_name
    refresh_token = request.cookies.get(cookie_name)
    return await service.refresh(
        refresh_token=refresh_token,
        request_id=getattr(request.state, "request_id", ""),
        response=response,
    )


@router.post(
    "/api/v1/auth/password/forgot",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def forgot_password(
    payload: ForgotPasswordRequest,
    service: AuthService = Depends(get_auth_service),
) -> MessageResponse:
    await service.forgot_password(email=str(payload.email))
    return MessageResponse(
        status="accepted",
        message="If an active account matches that email, a password reset link has been sent.",
    )


@router.post("/api/v1/auth/password/reset", response_model=MessageResponse)
async def reset_password(
    payload: ResetPasswordRequest,
    request: Request,
    response: Response,
    service: AuthService = Depends(get_auth_service),
) -> MessageResponse:
    await service.reset_password(
        token_hash=payload.token_hash,
        new_password=payload.new_password,
        request_id=getattr(request.state, "request_id", ""),
        response=response,
    )
    return MessageResponse(
        status="ok",
        message="Password updated and all prior sessions have been revoked.",
    )


@router.post("/api/v1/auth/password/change", response_model=AuthTokenResponse)
async def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: AuthService = Depends(get_auth_service),
) -> AuthTokenResponse:
    return await service.change_password(
        principal=principal,
        current_password=payload.current_password,
        new_password=payload.new_password,
        request_id=getattr(request.state, "request_id", ""),
        response=response,
    )


@router.get("/api/v1/auth/mfa/status", response_model=MfaStatusResponse)
async def mfa_status(
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: AuthService = Depends(get_auth_service),
) -> MfaStatusResponse:
    return await service.get_mfa_status(principal=principal)


@router.post("/api/v1/auth/mfa/enroll", response_model=MfaEnrollResponse)
async def mfa_enroll(
    payload: MfaEnrollRequest,
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: AuthService = Depends(get_auth_service),
) -> MfaEnrollResponse:
    return await service.enroll_mfa(
        principal=principal,
        friendly_name=payload.friendly_name,
    )


@router.post("/api/v1/auth/mfa/challenge", response_model=MfaChallengeResponse)
async def mfa_challenge(
    payload: MfaChallengeRequest,
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: AuthService = Depends(get_auth_service),
) -> MfaChallengeResponse:
    return await service.challenge_mfa(
        principal=principal,
        factor_id=payload.factor_id,
    )


@router.post("/api/v1/auth/mfa/verify", response_model=AuthTokenResponse)
async def mfa_verify(
    payload: MfaVerifyRequest,
    request: Request,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: AuthService = Depends(get_auth_service),
) -> AuthTokenResponse:
    return await service.verify_mfa(
        principal=principal,
        factor_id=payload.factor_id,
        challenge_id=payload.challenge_id,
        code=payload.code,
        client_ip=getattr(request.state, "client_ip", "unknown"),
        request_id=getattr(request.state, "request_id", ""),
        response=response,
    )


@router.delete("/api/v1/auth/mfa/factors/{factor_id}", response_model=MessageResponse)
async def mfa_unenroll(
    factor_id: str,
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: AuthService = Depends(get_auth_service),
) -> MessageResponse:
    await service.unenroll_mfa(principal=principal, factor_id=factor_id)
    return MessageResponse(status="ok", message="MFA factor removed.")


@router.post("/api/v1/auth/logout", response_model=MessageResponse)
async def logout(
    response: Response,
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: AuthService = Depends(get_auth_service),
) -> MessageResponse:
    await service.logout(principal=principal, response=response)
    return MessageResponse(status="ok", message="Signed out of this device.")


@router.post("/api/v1/auth/logout-all", response_model=MessageResponse)
async def logout_all(
    request: Request,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: AuthService = Depends(get_auth_service),
) -> MessageResponse:
    await service.logout_all(
        principal=principal,
        request_id=getattr(request.state, "request_id", ""),
        response=response,
    )
    return MessageResponse(status="ok", message="Signed out across all devices.")


@router.post(
    "/api/v1/auth/active-clinic",
    response_model=ActiveClinicSwitchResponse,
    dependencies=[Depends(validate_cookie_origin)],
)
async def switch_active_clinic(
    payload: SwitchActiveClinicRequest,
    request: Request,
    response: Response,
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: AuthService = Depends(get_auth_service),
) -> ActiveClinicSwitchResponse:
    cookie_name = request.app.state.settings.refresh_cookie_name
    refresh_token = request.cookies.get(cookie_name)
    return await service.switch_active_clinic(
        principal=principal,
        target_clinic_id=payload.clinic_id,
        refresh_token=refresh_token,
        request_id=getattr(request.state, "request_id", ""),
        response=response,
    )


@router.get("/api/v1/auth/me", response_model=AuthMeResponse)
async def get_me(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: AuthService = Depends(get_auth_service),
) -> AuthMeResponse:
    return await service.get_me(
        principal=principal,
        request_id=getattr(request.state, "request_id", ""),
    )


@router.patch("/api/v1/auth/profile", response_model=AuthMeResponse)
async def update_profile(
    payload: UpdateProfileRequest,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: AuthService = Depends(get_auth_service),
) -> AuthMeResponse:
    return await service.update_profile(
        principal=principal,
        full_name=payload.full_name,
        preferred_locale=payload.preferred_locale,
        timezone=payload.timezone,
        request_id=getattr(request.state, "request_id", ""),
    )


@router.get(
    "/api/v1/clinics/{clinic_id}/session-check",
    response_model=ClinicSessionCheckResponse,
)
async def clinic_session_check(
    clinic_id: uuid.UUID = Path(...),
    tenant: TenantPrincipal = Depends(require_active_clinic_access),
) -> ClinicSessionCheckResponse:
    """Protected clinic-context probe proving ADR-03, live membership & NEG-17 enforcement."""
    return ClinicSessionCheckResponse(
        clinic_id=clinic_id,
        user_id=tenant.user_id,
        aal="aal2" if tenant.principal.claims.aal == "aal2" else "aal1",
        active_clinic_session_version=tenant.principal.user_state.active_clinic_session_version,
        membership_auth_version=tenant.clinic_ctx.auth_version,
        roles=list(tenant.role_codes),
    )
