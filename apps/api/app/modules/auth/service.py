"""Auth Proxy Service implementing ADR-08, NEG-04B, NEG-17, and Owner-modified ADR-03.

Supabase GoTrue verification boundary:
- Verified GoTrue behavior: GoTrue issues RS256/ES256 stateless Access JWTs and revokes refresh
  sessions on `POST /auth/v1/logout?scope=others|global|local`. GoTrue does NOT revoke already-
  issued Access JWTs prior to `exp`.
- ClinicSphere enforcement: Immediate 0-second invalidation of every pre-switch Access JWT across
  all devices and browsers is enforced server-side by FastAPI + PostgreSQL via the signed,
  access-token-bound `X-Clinic-Session` binding (`active_clinic_session_version` + `cid` + `ath`).
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import Response

from app.core.config import Settings
from app.core.errors import ProblemError
from app.core.logging import get_logger
from app.core.ratelimit.backend import (
    AUTH_LOGIN_RULES,
    AUTH_MFA_RULES,
    RateLimiterBackend,
    RouteCategory,
)
from app.core.security.jwks import JWKSJwtVerifier, VerifiedTokenClaims
from app.core.security.session_binding import SessionBindingManager
from app.core.security.supabase_auth import (
    AuthSessionTokens,
    SupabaseAuthClient,
)
from app.modules.auth.dependencies import AuthenticatedPrincipal
from app.modules.auth.repository import (
    AuthRepository,
    AuthUserState,
    RepositoryAccountInactiveError,
    RepositoryConcurrentSwitchError,
    RepositoryMembershipRequiredError,
)
from app.modules.auth.schemas import (
    ActiveClinicContextResponse,
    ActiveClinicSwitchResponse,
    AuthMeResponse,
    AuthTokenResponse,
    MfaChallengeResponse,
    MfaEnrollResponse,
    MfaFactorResponse,
    MfaStatusResponse,
    UserClinicMembershipResponse,
    UserProfileResponse,
)
from app.modules.rbac.catalog import resolve_permissions_for_roles, roles_require_mfa

logger = get_logger(__name__)


def _email_hash(email: str) -> str:
    return hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()[:16]


def _coerce_aal(aal: str) -> Literal["aal1", "aal2"]:
    return "aal2" if aal == "aal2" else "aal1"


def _coerce_locale(locale: str) -> Literal["en", "kn"]:
    return "kn" if locale == "kn" else "en"


class AuthService:
    def __init__(
        self,
        *,
        settings: Settings,
        auth_client: SupabaseAuthClient,
        jwt_verifier: JWKSJwtVerifier,
        session_binding_manager: SessionBindingManager,
        repository: AuthRepository,
        rate_limiter: RateLimiterBackend,
    ) -> None:
        self.settings = settings
        self.auth_client = auth_client
        self.jwt_verifier = jwt_verifier
        self.session_binding_manager = session_binding_manager
        self.repository = repository
        self.rate_limiter = rate_limiter

    def set_refresh_cookie(self, response: Response, refresh_token: str) -> None:
        response.set_cookie(
            key=self.settings.refresh_cookie_name,
            value=refresh_token,
            max_age=self.settings.refresh_cookie_max_age_seconds,
            path=self.settings.refresh_cookie_path,
            httponly=True,
            secure=self.settings.refresh_cookie_secure,
            samesite=self.settings.refresh_cookie_samesite,
        )

    def clear_refresh_cookie(self, response: Response) -> None:
        response.delete_cookie(
            key=self.settings.refresh_cookie_name,
            path=self.settings.refresh_cookie_path,
            httponly=True,
            secure=self.settings.refresh_cookie_secure,
            samesite=self.settings.refresh_cookie_samesite,
        )

    def _mint_binding(
        self,
        *,
        tokens: AuthSessionTokens,
        claims: VerifiedTokenClaims,
        state: AuthUserState,
        issued_at: datetime | None = None,
    ) -> str:
        return self.session_binding_manager.issue(
            user_id=state.user_id,
            raw_access_token=tokens.access_token,
            active_clinic_id=state.active_clinic_id,
            active_clinic_session_version=state.active_clinic_session_version,
            expires_at=claims.exp,
            issued_at=issued_at,
        )

    async def get_me(
        self, *, principal: AuthenticatedPrincipal, request_id: str
    ) -> AuthMeResponse:
        st = principal.user_state
        memberships = await self.repository.list_user_memberships(
            user_id=st.user_id,
            request_id=request_id,
        )
        active_clinic_requires_mfa = (
            st.active_clinic_id is not None
            and principal.claims.aal != "aal2"
            and any(
                m.clinic_id == st.active_clinic_id
                and m.membership_status == "active"
                and roles_require_mfa(m.role_codes)
                for m in memberships
            )
        )
        return AuthMeResponse(
            user_id=st.user_id,
            email=st.email,
            status=st.status,
            is_platform_admin=st.is_platform_admin,
            aal=_coerce_aal(principal.claims.aal),
            mfa_enforced_by_role=st.mfa_enforced_by_role,
            mfa_required=principal.mfa_required or active_clinic_requires_mfa,
            idle_timeout_minutes=st.idle_timeout_minutes,
            profile=UserProfileResponse(
                full_name=st.full_name,
                preferred_locale=_coerce_locale(st.preferred_locale),
                timezone=st.timezone,
                avatar_storage_path=st.avatar_storage_path,
            ),
            clinic_context=ActiveClinicContextResponse(
                active_clinic_id=st.active_clinic_id,
                active_clinic_session_version=st.active_clinic_session_version,
                active_clinic_switched_at=st.active_clinic_switched_at,
            ),
            memberships=[
                UserClinicMembershipResponse(
                    membership_id=m.membership_id,
                    clinic_id=m.clinic_id,
                    clinic_slug=m.clinic_slug,
                    clinic_code=m.clinic_code,
                    clinic_name=m.clinic_name,
                    clinic_status=m.clinic_status,
                    membership_status=m.membership_status,
                    auth_version=m.auth_version,
                    roles=list(m.role_codes),
                    permissions=sorted(resolve_permissions_for_roles(m.role_codes)),
                )
                for m in memberships
            ],
        )

    def _build_token_response(
        self,
        tokens: AuthSessionTokens,
        claims: VerifiedTokenClaims,
        state: AuthUserState,
        *,
        issued_at: datetime | None = None,
    ) -> AuthTokenResponse:
        coerced_aal = _coerce_aal(claims.aal)
        requires_mfa = (state.mfa_enforced_by_role or state.is_platform_admin) and (
            coerced_aal != "aal2"
        )
        binding_token = self._mint_binding(
            tokens=tokens,
            claims=claims,
            state=state,
            issued_at=issued_at,
        )
        return AuthTokenResponse(
            access_token=tokens.access_token,
            session_binding_token=binding_token,
            token_type=tokens.token_type,
            expires_in=tokens.expires_in,
            aal=coerced_aal,
            mfa_required=requires_mfa,
            active_clinic_id=state.active_clinic_id,
            active_clinic_session_version=state.active_clinic_session_version,
        )

    async def login(
        self,
        *,
        email: str,
        password: str,
        client_ip: str,
        request_id: str,
        response: Response,
    ) -> AuthTokenResponse:
        # Per-(IP, email) dual fixed-window brute-force guard (2/10s + 5/60s, PATCH-F2)
        if self.settings.rate_limit_enabled:
            decision = self.rate_limiter.check_and_increment(
                bucket_key=f"auth_login:{client_ip}:{_email_hash(email)}",
                rules=AUTH_LOGIN_RULES,
                category=RouteCategory.AUTH,
            )
            if not decision.allowed:
                raise ProblemError(
                    status_code=decision.status_code,
                    code="RATE_LIMITED"
                    if decision.status_code == 429
                    else "RATE_LIMITER_UNAVAILABLE",
                    title="Too many login attempts"
                    if decision.status_code == 429
                    else "Service temporarily unavailable",
                    detail="Please wait before attempting to sign in again.",
                    headers={"Retry-After": str(decision.retry_after)},
                )

        tokens = await self.auth_client.sign_in_with_password(
            email=email.strip().lower(),
            password=password,
        )
        claims = await self.jwt_verifier.verify_access_token(tokens.access_token)
        state = await self.repository.get_user_state(
            user_id=claims.user_id, request_id=request_id
        )
        if state is None or state.status != "active":
            raise ProblemError(
                status_code=401,
                code="INVALID_CREDENTIALS",
                title="Authentication failed",
                detail="Invalid email or password.",
            )

        self.set_refresh_cookie(response, tokens.refresh_token)
        logger.info("auth_login_succeeded", user_id=str(state.user_id), aal=claims.aal)
        return self._build_token_response(tokens, claims, state)

    async def refresh(
        self,
        *,
        refresh_token: str | None,
        request_id: str,
        response: Response,
    ) -> AuthTokenResponse:
        if not refresh_token:
            raise ProblemError(
                status_code=401,
                code="MISSING_REFRESH_COOKIE",
                title="Session expired",
                detail="No refresh session cookie was provided.",
            )

        # GoTrue validates & rotates the refresh token (rejects cookies revoked by scope=others)
        tokens = await self.auth_client.refresh_session(refresh_token=refresh_token)
        claims = await self.jwt_verifier.verify_access_token(tokens.access_token)
        state = await self.repository.get_user_state(
            user_id=claims.user_id, request_id=request_id
        )
        if state is None or state.status != "active":
            self.clear_refresh_cookie(response)
            raise ProblemError(
                status_code=403,
                code="ACCOUNT_INACTIVE",
                title="Account unavailable",
                detail="Your account is suspended or deactivated.",
            )

        self.set_refresh_cookie(response, tokens.refresh_token)
        return self._build_token_response(tokens, claims, state)

    async def forgot_password(self, *, email: str) -> None:
        # Strictly injects server-owned redirect URL (never trusts any client-provided URL)
        await self.auth_client.recover_password(
            email=email.strip().lower(),
            redirect_to=self.settings.password_reset_redirect_url,
        )

    async def reset_password(
        self,
        *,
        token_hash: str,
        new_password: str,
        request_id: str,
        response: Response,
    ) -> None:
        tokens = await self.auth_client.verify_recovery_token(token_hash=token_hash)
        claims = await self.jwt_verifier.verify_access_token(tokens.access_token)
        await self.auth_client.update_password(
            access_token=tokens.access_token,
            new_password=new_password,
        )
        now = datetime.now(UTC)
        await self.repository.set_sessions_revoked_before(
            user_id=claims.user_id,
            revoked_at=now,
            request_id=request_id,
            bump_clinic_session_version=True,
        )
        await self.auth_client.logout(access_token=tokens.access_token, scope="global")
        self.clear_refresh_cookie(response)
        logger.info("auth_password_reset_completed", user_id=str(claims.user_id))

    async def change_password(
        self,
        *,
        principal: AuthenticatedPrincipal,
        current_password: str,
        new_password: str,
        request_id: str,
        response: Response,
    ) -> AuthTokenResponse:
        if principal.mfa_required:
            raise ProblemError(
                status_code=403,
                code="MFA_REQUIRED",
                title="Multi-factor authentication required",
                detail="Elevate session to AAL2 before changing password.",
            )

        await self.auth_client.sign_in_with_password(
            email=principal.user_state.email,
            password=current_password,
        )
        await self.auth_client.update_password(
            access_token=principal.access_token,
            new_password=new_password,
        )
        await self.auth_client.logout(access_token=principal.access_token, scope="others")
        fresh = await self.auth_client.sign_in_with_password(
            email=principal.user_state.email,
            password=new_password,
        )
        fresh_claims = await self.jwt_verifier.verify_access_token(fresh.access_token)
        revoked_at = datetime.now(UTC)
        updated_state = await self.repository.set_sessions_revoked_before(
            user_id=principal.user_state.user_id,
            revoked_at=revoked_at,
            request_id=request_id,
            bump_clinic_session_version=True,
        )
        if updated_state is None:
            raise ProblemError(
                status_code=401,
                code="USER_NOT_FOUND",
                title="Authentication required",
                detail="User identity not found.",
            )
        # Issue fresh binding strictly after revoked_at so only the new session survives
        issued_after = revoked_at + timedelta(microseconds=1)
        self.set_refresh_cookie(response, fresh.refresh_token)
        logger.info("auth_password_changed", user_id=str(principal.user_state.user_id))
        return self._build_token_response(
            fresh, fresh_claims, updated_state, issued_at=issued_after
        )

    async def get_mfa_status(self, *, principal: AuthenticatedPrincipal) -> MfaStatusResponse:
        factors = await self.auth_client.list_mfa_factors(access_token=principal.access_token)
        return MfaStatusResponse(
            aal=_coerce_aal(principal.claims.aal),
            mfa_enforced_by_role=principal.user_state.mfa_enforced_by_role,
            mfa_required=principal.mfa_required,
            factors=[
                MfaFactorResponse(
                    id=f.id,
                    factor_type=f.factor_type,
                    status=f.status,
                    friendly_name=f.friendly_name,
                )
                for f in factors
            ],
        )

    async def enroll_mfa(
        self, *, principal: AuthenticatedPrincipal, friendly_name: str
    ) -> MfaEnrollResponse:
        enrolled = await self.auth_client.enroll_totp(
            access_token=principal.access_token,
            friendly_name=friendly_name,
        )
        return MfaEnrollResponse(
            factor_id=enrolled.factor_id,
            factor_type=enrolled.factor_type,
            qr_code=enrolled.qr_code,
            secret=enrolled.secret,
            uri=enrolled.uri,
        )

    async def challenge_mfa(
        self, *, principal: AuthenticatedPrincipal, factor_id: str
    ) -> MfaChallengeResponse:
        result = await self.auth_client.challenge_mfa(
            access_token=principal.access_token,
            factor_id=factor_id,
        )
        return MfaChallengeResponse(
            challenge_id=result.challenge_id,
            expires_at=result.expires_at,
        )

    async def verify_mfa(
        self,
        *,
        principal: AuthenticatedPrincipal,
        factor_id: str,
        challenge_id: str,
        code: str,
        client_ip: str,
        request_id: str,
        response: Response,
    ) -> AuthTokenResponse:
        # Strict dual fixed-window TOTP brute-force guard (2/10s + 5/60s) per (IP, user_id)
        if self.settings.rate_limit_enabled:
            decision = self.rate_limiter.check_and_increment(
                bucket_key=f"auth_mfa_verify:{client_ip}:{principal.user_state.user_id}",
                rules=AUTH_MFA_RULES,
                category=RouteCategory.AUTH,
            )
            if not decision.allowed:
                raise ProblemError(
                    status_code=decision.status_code,
                    code="RATE_LIMITED"
                    if decision.status_code == 429
                    else "RATE_LIMITER_UNAVAILABLE",
                    title="Too many MFA attempts"
                    if decision.status_code == 429
                    else "Service temporarily unavailable",
                    detail="Please wait before submitting another verification code.",
                    headers={"Retry-After": str(decision.retry_after)},
                )

        tokens = await self.auth_client.verify_mfa(
            access_token=principal.access_token,
            factor_id=factor_id,
            challenge_id=challenge_id,
            code=code,
        )
        claims = await self.jwt_verifier.verify_access_token(tokens.access_token)
        await self.repository.mark_mfa_verified(
            user_id=principal.user_state.user_id,
            verified_at=datetime.now(UTC),
            request_id=request_id,
        )
        # Re-read state so new AAL2 binding captures current active_clinic_session_version
        latest_state = await self.repository.get_user_state(
            user_id=principal.user_state.user_id, request_id=request_id
        )
        if latest_state is None or latest_state.status != "active":
            raise ProblemError(
                status_code=403,
                code="ACCOUNT_INACTIVE",
                title="Account unavailable",
                detail="Your account is suspended or deactivated.",
            )
        if (
            latest_state.active_clinic_session_version
            != principal.session_binding.clinic_session_version
        ):
            raise ProblemError(
                status_code=401,
                code="SESSION_SUPERSEDED_BY_CLINIC_SWITCH",
                title="Session superseded",
                detail="Your active clinic changed during MFA verification. Sign in again.",
            )

        self.set_refresh_cookie(response, tokens.refresh_token)
        logger.info(
            "auth_mfa_verified",
            user_id=str(latest_state.user_id),
            aal=claims.aal,
        )
        return self._build_token_response(tokens, claims, latest_state)

    async def unenroll_mfa(
        self, *, principal: AuthenticatedPrincipal, factor_id: str
    ) -> None:
        if principal.claims.aal != "aal2":
            raise ProblemError(
                status_code=403,
                code="MFA_REQUIRED",
                title="AAL2 session required",
                detail="Removing an MFA factor requires an AAL2 verified session.",
            )
        factors = await self.auth_client.list_mfa_factors(access_token=principal.access_token)
        verified_factors = [f for f in factors if f.status == "verified"]
        is_mandatory = (
            principal.user_state.mfa_enforced_by_role
            or principal.user_state.is_platform_admin
        )
        if (
            is_mandatory
            and len(verified_factors) <= 1
            and any(f.id == factor_id for f in verified_factors)
        ):
            raise ProblemError(
                status_code=409,
                code="MFA_LAST_FACTOR_PROTECTED",
                title="Cannot remove last MFA factor",
                detail="Enroll a replacement authenticator before removing your final MFA factor.",
            )
        await self.auth_client.unenroll_mfa(
            access_token=principal.access_token,
            factor_id=factor_id,
        )
        logger.info("auth_mfa_unenrolled", user_id=str(principal.user_state.user_id))

    async def logout(
        self, *, principal: AuthenticatedPrincipal, response: Response
    ) -> None:
        await self.auth_client.logout(access_token=principal.access_token, scope="local")
        self.clear_refresh_cookie(response)
        logger.info("auth_logout_local", user_id=str(principal.user_state.user_id))

    async def logout_all(
        self,
        *,
        principal: AuthenticatedPrincipal,
        request_id: str,
        response: Response,
    ) -> None:
        """NEG-04B: Immediately invalidate all active sessions & unexpired JWTs globally."""
        now = datetime.now(UTC)
        await self.repository.set_sessions_revoked_before(
            user_id=principal.user_state.user_id,
            revoked_at=now,
            request_id=request_id,
            bump_clinic_session_version=True,
        )
        await self.auth_client.logout(access_token=principal.access_token, scope="global")
        self.clear_refresh_cookie(response)
        logger.info("auth_logout_all_global", user_id=str(principal.user_state.user_id))

    async def switch_active_clinic(
        self,
        *,
        principal: AuthenticatedPrincipal,
        target_clinic_id: uuid.UUID,
        refresh_token: str | None,
        request_id: str,
        response: Response,
    ) -> ActiveClinicSwitchResponse:
        """Owner-modified ADR-03: atomic single-active-clinic switch across all devices/browsers.

        1. Requires AAL2 when MFA is enforced, plus valid refresh cookie before mutating state.
        2. Executes ONE atomic locked DB transaction (`SELECT ... FOR UPDATE`) verifying:
           - `users.status == 'active'`
           - `active_clinic_session_version == binding.clinic_session_version` (CAS: concurrent
             losers fail cleanly with `409 CONCURRENT_CLINIC_SWITCH` and never touch GoTrue!)
           - live active clinic membership inside the lock
           - Idempotent `A -> A` returns `switched=False, other_sessions_revoked=False` without
             version bump or GoTrue churn (still re-validates active membership!).
           - `A -> B` (or `None -> A`) commits `active_clinic_id = B`, increments
             `active_clinic_session_version`, and invalidates EVERY pre-switch session immediately
             even within the same millisecond!
        3. Calls GoTrue `logout(scope='others')` (revokes other devices' refresh sessions) and
           rotates the switching device's refresh token.
        4. Re-verifies active clinic membership & version post-GoTrue BEFORE minting the new
           `X-Clinic-Session` binding (catches mid-switch membership suspension fail-closed!).
        """
        if principal.mfa_required:
            raise ProblemError(
                status_code=403,
                code="MFA_REQUIRED",
                title="Multi-factor authentication required",
                detail="Complete MFA verification before switching clinics.",
            )

        # Role-level MFA guard (NEG-17): an AAL1 session cannot switch into an MFA-mandatory
        # target role (clinic_owner/clinic_admin) OR revoke an active MFA-mandatory clinic session!
        if principal.claims.aal != "aal2":
            target_ctx = await self.repository.get_clinic_membership_context(
                user_id=principal.user_state.user_id,
                clinic_id=target_clinic_id,
                request_id=request_id,
            )
            if (
                target_ctx is not None
                and target_ctx.membership_status == "active"
                and roles_require_mfa(target_ctx.role_codes)
            ):
                raise ProblemError(
                    status_code=403,
                    code="MFA_REQUIRED",
                    title="Multi-factor authentication required",
                    detail="Target clinic role requires an AAL2 MFA-verified session.",
                )
            current_cid = principal.user_state.active_clinic_id
            if current_cid is not None and current_cid != target_clinic_id:
                current_ctx = await self.repository.get_clinic_membership_context(
                    user_id=principal.user_state.user_id,
                    clinic_id=current_cid,
                    request_id=request_id,
                )
                if (
                    current_ctx is not None
                    and current_ctx.membership_status == "active"
                    and roles_require_mfa(current_ctx.role_codes)
                ):
                    raise ProblemError(
                        status_code=403,
                        code="MFA_REQUIRED",
                        title="Multi-factor authentication required",
                        detail="Active clinic role requires AAL2 MFA before switching clinics.",
                    )

        if not refresh_token:
            raise ProblemError(
                status_code=401,
                code="MISSING_REFRESH_COOKIE",
                title="Session cookie required",
                detail="A valid refresh session cookie is required to switch active clinic.",
            )

        expected_version = principal.session_binding.clinic_session_version
        now = datetime.now(UTC)

        try:
            commit_result = await self.repository.commit_active_clinic_switch(
                user_id=principal.user_state.user_id,
                target_clinic_id=target_clinic_id,
                expected_version=expected_version,
                switched_at=now,
                request_id=request_id,
            )
        except RepositoryAccountInactiveError as exc:
            raise ProblemError(
                status_code=403,
                code="ACCOUNT_INACTIVE",
                title="Account unavailable",
                detail="Your account is suspended or deactivated.",
            ) from exc
        except RepositoryMembershipRequiredError as exc:
            raise ProblemError(
                status_code=403,
                code="CLINIC_MEMBERSHIP_REQUIRED",
                title="Clinic access denied",
                detail="You do not hold an active membership for the requested clinic.",
            ) from exc
        except RepositoryConcurrentSwitchError as exc:
            raise ProblemError(
                status_code=409,
                code="CONCURRENT_CLINIC_SWITCH",
                title="Concurrent clinic switch conflict",
                detail="Another request already switched your active clinic. Refresh and retry.",
            ) from exc

        # Idempotent selection of the already-active clinic (A -> A): membership verified above,
        # no version bump and no GoTrue session revocation needed.
        if not commit_result.switched:
            st = commit_result.state
            assert st.active_clinic_id is not None
            remaining_sec = max(
                0, int(principal.claims.exp.timestamp() - datetime.now(UTC).timestamp())
            )
            return ActiveClinicSwitchResponse(
                access_token=principal.access_token,
                session_binding_token=principal.raw_session_binding,
                token_type="bearer",  # noqa: S106
                expires_in=remaining_sec,
                aal=_coerce_aal(principal.claims.aal),
                active_clinic_id=st.active_clinic_id,
                active_clinic_session_version=st.active_clinic_session_version,
                active_clinic_switched_at=st.active_clinic_switched_at,
                switched=False,
                other_sessions_revoked=False,
            )

        committed_version = commit_result.state.active_clinic_session_version

        # Revoke other devices' refresh sessions in Supabase Auth & rotate switching device cookie
        await self.auth_client.logout(access_token=principal.access_token, scope="others")
        rotated = await self.auth_client.refresh_session(refresh_token=refresh_token)
        rotated_claims = await self.jwt_verifier.verify_access_token(rotated.access_token)

        # Post-GoTrue verification: catches membership suspension or concurrent state change
        # that happened during the GoTrue network call BEFORE minting the new session binding!
        try:
            verified_state = await self.repository.verify_or_rollback_post_switch(
                user_id=principal.user_state.user_id,
                target_clinic_id=target_clinic_id,
                committed_version=committed_version,
                request_id=request_id,
            )
        except RepositoryAccountInactiveError as exc:
            self.clear_refresh_cookie(response)
            raise ProblemError(
                status_code=403,
                code="ACCOUNT_INACTIVE",
                title="Account unavailable",
                detail="Your account is suspended or deactivated.",
            ) from exc
        except RepositoryMembershipRequiredError as exc:
            self.clear_refresh_cookie(response)
            raise ProblemError(
                status_code=403,
                code="CLINIC_MEMBERSHIP_REQUIRED",
                title="Clinic access denied",
                detail="Your membership for the target clinic was suspended during the switch.",
            ) from exc
        except RepositoryConcurrentSwitchError as exc:
            raise ProblemError(
                status_code=409,
                code="CONCURRENT_CLINIC_SWITCH",
                title="Concurrent clinic switch conflict",
                detail="Another request superseded this clinic switch mid-flight.",
            ) from exc

        new_binding = self._mint_binding(
            tokens=rotated,
            claims=rotated_claims,
            state=verified_state,
        )
        self.set_refresh_cookie(response, rotated.refresh_token)
        logger.info(
            "auth_active_clinic_switched",
            user_id=str(verified_state.user_id),
            active_clinic_id=str(target_clinic_id),
            version=verified_state.active_clinic_session_version,
        )
        assert verified_state.active_clinic_id is not None
        return ActiveClinicSwitchResponse(
            access_token=rotated.access_token,
            session_binding_token=new_binding,
            token_type=rotated.token_type,
            expires_in=rotated.expires_in,
            aal=_coerce_aal(rotated_claims.aal),
            active_clinic_id=verified_state.active_clinic_id,
            active_clinic_session_version=verified_state.active_clinic_session_version,
            active_clinic_switched_at=verified_state.active_clinic_switched_at,
            switched=True,
            other_sessions_revoked=True,
        )

    async def update_profile(
        self,
        *,
        principal: AuthenticatedPrincipal,
        full_name: str | None,
        preferred_locale: str | None,
        timezone: str | None,
        request_id: str,
    ) -> AuthMeResponse:
        updated = await self.repository.update_profile(
            user_id=principal.user_state.user_id,
            full_name=full_name,
            preferred_locale=preferred_locale,
            timezone=timezone,
            request_id=request_id,
        )
        updated_principal = AuthenticatedPrincipal(
            claims=principal.claims,
            session_binding=principal.session_binding,
            user_state=updated,
            access_token=principal.access_token,
            raw_session_binding=principal.raw_session_binding,
        )
        return await self.get_me(principal=updated_principal, request_id=request_id)
