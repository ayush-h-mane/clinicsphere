"""Authentication, MFA AAL2, Origin CSRF, Owner-modified ADR-03 & Tenant RBAC dependencies.

Security enforcement contract (Phase 1 + Phase 2):
- Every protected request MUST present BOTH:
  1) `Authorization: Bearer <supabase_access_jwt>` (verified asymmetrically via JWKS)
  2) `X-Clinic-Session: <fastapi_signed_binding>` (verified via HMAC-SHA256 + `ath` digest match)
- `get_current_principal` enforces on EVERY protected request:
  - `users.status == 'active'`
  - microsecond-precision `binding.issued_at > db.sessions_revoked_before` (NEG-04B)
  - `binding.clinic_session_version == db.active_clinic_session_version` (ADR-03)
  - `binding.clinic_id == db.active_clinic_id` (ADR-03)
- `require_active_clinic_access` enforces on EVERY `/api/v1/clinics/{clinic_id}/*` route:
  - `active_clinic_id == path clinic_id` (`403 ACTIVE_CLINIC_MISMATCH`)
  - live `clinic_memberships.status == 'active'` (`403 CLINIC_MEMBERSHIP_REQUIRED`)
  - live `clinics.status == 'active'` (`403 CLINIC_INACTIVE`)
  - live `membership_roles` -> canonical 74-permission set (strictly scoped to `clinic_id`!)
  - `aal2` MFA if account flag, platform admin, OR any active role in `clinic_id` requires MFA
    (`clinic_owner`, `clinic_admin` -> `403 MFA_REQUIRED`, NEG-17)
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from fastapi import Depends, Header, Path, Request

from app.core.config import Settings
from app.core.errors import ProblemError
from app.core.security.jwks import JWKSJwtVerifier, VerifiedTokenClaims
from app.core.security.session_binding import SessionBindingManager, VerifiedSessionBinding
from app.modules.auth.repository import (
    ActiveClinicMembershipContext,
    AuthRepository,
    AuthUserState,
)
from app.modules.rbac.catalog import resolve_permissions_for_roles, roles_require_mfa


@dataclass(frozen=True, slots=True)
class AuthenticatedPrincipal:
    claims: VerifiedTokenClaims
    session_binding: VerifiedSessionBinding
    user_state: AuthUserState
    access_token: str
    raw_session_binding: str

    @property
    def mfa_required(self) -> bool:
        requires_mfa = self.user_state.mfa_enforced_by_role or self.user_state.is_platform_admin
        return requires_mfa and self.claims.aal != "aal2"


@dataclass(frozen=True, slots=True)
class TenantPrincipal:
    """Verified active-clinic principal carrying live clinic membership, roles, & permissions."""

    principal: AuthenticatedPrincipal
    clinic_ctx: ActiveClinicMembershipContext
    permissions: frozenset[str]

    @property
    def user_id(self) -> uuid.UUID:
        return self.principal.user_state.user_id

    @property
    def clinic_id(self) -> uuid.UUID:
        return self.clinic_ctx.clinic_id

    @property
    def role_codes(self) -> tuple[str, ...]:
        return self.clinic_ctx.role_codes


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_auth_repository(request: Request) -> AuthRepository:
    return request.app.state.auth_repository


def get_jwt_verifier(request: Request) -> JWKSJwtVerifier:
    return request.app.state.jwt_verifier


def get_session_binding_manager(request: Request) -> SessionBindingManager:
    return request.app.state.session_binding_manager


def validate_cookie_origin(
    request: Request,
    settings: Settings = Depends(get_app_settings),
) -> None:
    """Enforce strict Origin allow-list on cookie-authenticated auth mutations (ADR-08)."""
    origin = request.headers.get("Origin", "").strip()
    if not origin or origin not in settings.allowed_origins_list:
        raise ProblemError(
            status_code=403,
            code="INVALID_ORIGIN",
            title="Forbidden origin",
            detail="Request origin is not permitted for cookie-authenticated auth operations.",
        )


def _extract_bearer_token(authorization: str | None) -> str:
    if not authorization:
        raise ProblemError(
            status_code=401,
            code="MISSING_TOKEN",
            title="Authentication required",
            detail="Bearer access token is required.",
        )
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise ProblemError(
            status_code=401,
            code="INVALID_AUTH_HEADER",
            title="Authentication required",
            detail="Authorization header must use Bearer token format.",
        )
    return parts[1].strip()


async def get_current_principal(
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
    settings: Settings = Depends(get_app_settings),
    verifier: JWKSJwtVerifier = Depends(get_jwt_verifier),
    binding_mgr: SessionBindingManager = Depends(get_session_binding_manager),
    repo: AuthRepository = Depends(get_auth_repository),
) -> AuthenticatedPrincipal:
    """Verify JWT + access-token-bound clinic session version on EVERY protected request."""
    token = _extract_bearer_token(authorization)
    claims = await verifier.verify_access_token(token)

    raw_binding = request.headers.get(settings.session_binding_header, "").strip()
    binding = binding_mgr.verify(
        raw_binding,
        expected_user_id=claims.user_id,
        raw_access_token=token,
    )

    request_id = getattr(request.state, "request_id", "")
    user_state = await repo.get_user_state(user_id=claims.user_id, request_id=request_id)
    if user_state is None:
        raise ProblemError(
            status_code=401,
            code="USER_NOT_FOUND",
            title="Authentication required",
            detail="User identity is not provisioned in ClinicSphere.",
        )
    if user_state.status != "active":
        raise ProblemError(
            status_code=403,
            code="ACCOUNT_INACTIVE",
            title="Account unavailable",
            detail="Your account is suspended or deactivated.",
        )

    # NEG-04B: Global revocation watermark checked with microsecond precision (no 1-second race!)
    if (
        user_state.sessions_revoked_before is not None
        and binding.issued_at <= user_state.sessions_revoked_before
    ):
        raise ProblemError(
            status_code=401,
            code="SESSION_REVOKED",
            title="Session revoked",
            detail="This session was revoked. Sign in again to continue.",
        )

    # Owner-modified ADR-03: enforce exact bound version & clinic on EVERY protected request!
    if (
        binding.clinic_session_version != user_state.active_clinic_session_version
        or binding.clinic_id != user_state.active_clinic_id
    ):
        raise ProblemError(
            status_code=401,
            code="SESSION_SUPERSEDED_BY_CLINIC_SWITCH",
            title="Session superseded",
            detail="Your active clinic session was superseded by a clinic switch. Sign in again.",
        )

    return AuthenticatedPrincipal(
        claims=claims,
        session_binding=binding,
        user_state=user_state,
        access_token=token,
        raw_session_binding=raw_binding,
    )


async def require_aal2_if_enforced(
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> AuthenticatedPrincipal:
    """Enforce NEG-17: privileged accounts MUST hold AAL2 before protected routes."""
    if principal.mfa_required:
        raise ProblemError(
            status_code=403,
            code="MFA_REQUIRED",
            title="Multi-factor authentication required",
            detail="Complete TOTP MFA verification to elevate this session to AAL2.",
        )
    return principal


async def require_active_clinic_access(
    request: Request,
    clinic_id: uuid.UUID = Path(...),
    principal: AuthenticatedPrincipal = Depends(require_aal2_if_enforced),
    repo: AuthRepository = Depends(get_auth_repository),
) -> TenantPrincipal:
    """Enforce Owner-modified ADR-03, live membership, clinic status, roles, and role-MFA."""
    state = principal.user_state
    if (
        state.active_clinic_id is None
        or state.active_clinic_id != clinic_id
        or principal.session_binding.clinic_id != clinic_id
    ):
        raise ProblemError(
            status_code=403,
            code="ACTIVE_CLINIC_MISMATCH",
            title="Clinic context inactive",
            detail="This clinic is not your active clinic. Switch active clinic to proceed.",
        )

    request_id = getattr(request.state, "request_id", "")
    clinic_ctx = await repo.get_clinic_membership_context(
        user_id=state.user_id,
        clinic_id=clinic_id,
        request_id=request_id,
    )
    if clinic_ctx is None or clinic_ctx.membership_status != "active":
        raise ProblemError(
            status_code=403,
            code="CLINIC_MEMBERSHIP_REQUIRED",
            title="Clinic access denied",
            detail="You do not hold an active membership for this clinic.",
        )

    if clinic_ctx.clinic_status != "active":
        raise ProblemError(
            status_code=403,
            code="CLINIC_INACTIVE",
            title="Clinic unavailable",
            detail="This clinic is currently not active.",
        )

    # Enforce AAL2 MFA whenever ANY role held in this clinic mandates MFA (Owner / Admin)
    if roles_require_mfa(clinic_ctx.role_codes) and principal.claims.aal != "aal2":
        raise ProblemError(
            status_code=403,
            code="MFA_REQUIRED",
            title="Multi-factor authentication required",
            detail="Your role in this clinic requires an AAL2 MFA-verified session.",
        )

    permissions = resolve_permissions_for_roles(clinic_ctx.role_codes)
    return TenantPrincipal(
        principal=principal,
        clinic_ctx=clinic_ctx,
        permissions=permissions,
    )
