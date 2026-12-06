"""Authentication, MFA AAL2, Origin CSRF, and Owner-modified ADR-03 dependencies.

Security enforcement contract (Owner-modified ADR-03):
- Every protected request MUST present BOTH:
  1) `Authorization: Bearer <supabase_access_jwt>` (verified asymmetrically via JWKS)
  2) `X-Clinic-Session: <fastapi_signed_binding>` (verified via HMAC-SHA256 + `ath` digest match)
- FastAPI NEVER relies on integer-second `jwt.iat < active_clinic_switched_at` for clinic-switch
  invalidation. Instead, EVERY protected request checks:
  - `binding.clinic_session_version == db.active_clinic_session_version`
  - `binding.clinic_id == db.active_clinic_id`
  - microsecond-precision `binding.issued_at > db.sessions_revoked_before` (NEG-04B)
- Clinic routes additionally enforce `binding.clinic_id == route clinic_id == db.active_clinic_id`
  and live active clinic membership (`is_active_member_of_clinic`).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from fastapi import Depends, Header, Path, Request

from app.core.config import Settings
from app.core.errors import ProblemError
from app.core.security.jwks import JWKSJwtVerifier, VerifiedTokenClaims
from app.core.security.session_binding import SessionBindingManager, VerifiedSessionBinding
from app.modules.auth.repository import AuthRepository, AuthUserState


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
    """Enforce NEG-17: privileged/clinical roles MUST hold AAL2 before protected routes."""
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
) -> AuthenticatedPrincipal:
    """Enforce Owner-modified ADR-03 single-active-clinic access on `/api/v1/clinics/{id}/*`.

    `get_current_principal` has already verified the cryptographic session binding signature,
    `ath` digest match, `binding.clinic_session_version == db.active_clinic_session_version`,
    and `binding.clinic_id == db.active_clinic_id`. Here we additionally verify the route's
    `clinic_id` matches the active clinic AND the user's membership is still active.
    """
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
    is_member = await repo.is_active_member_of_clinic(
        user_id=state.user_id,
        clinic_id=clinic_id,
        request_id=request_id,
    )
    if not is_member:
        raise ProblemError(
            status_code=403,
            code="CLINIC_MEMBERSHIP_REQUIRED",
            title="Clinic access denied",
            detail="You do not hold an active membership for this clinic.",
        )

    return principal
