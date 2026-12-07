"""Shared backend test fixtures: real RS256 JWKS keypair, mock GoTrue client & atomic repos.

Honesty note regarding Supabase Auth (GoTrue):
- `FakeSupabaseAuthClient` simulates verified GoTrue endpoints (stateless RS256 Access JWT
  issuance + refresh-session revocation on `logout(scope=local|global|others)`).
- Like real GoTrue, `FakeSupabaseAuthClient` NEVER retroactively invalidates already-issued
  Access JWTs; immediate invalidation is enforced solely by FastAPI + `SessionBindingManager`
  + `user_security_settings.active_clinic_session_version`.
- Mock tests prove FastAPI's server-side enforcement logic, NOT live GoTrue runtime behavior.
"""

from __future__ import annotations

import asyncio
import copy
import json
import secrets
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from app.core.config import Settings
from app.core.errors import ProblemError
from app.core.ratelimit.sqlite_wal import SQLiteWALRateLimiter
from app.core.security.jwks import JWKSJwtVerifier
from app.core.security.session_binding import SessionBindingManager
from app.core.security.supabase_auth import (
    AuthSessionTokens,
    LogoutScope,
    MfaChallengeResult,
    MfaEnrollResult,
    MfaFactorInfo,
)
from app.core.uuid7 import generate_uuid7
from app.modules.auth.dependencies import TenantPrincipal
from app.modules.auth.repository import (
    ActiveClinicMembershipContext,
    AuthUserState,
    ClinicSwitchCommitResult,
    RepositoryAccountInactiveError,
    RepositoryConcurrentSwitchError,
    RepositoryMembershipRequiredError,
    UserClinicMembershipSummary,
)
from app.modules.rbac.catalog import resolve_permissions_for_roles
from app.modules.tenants.repository import ClinicMemberRecord, ClinicProfileRecord


class RSATestKeyPair:
    """Real asymmetric RS256 keypair & JWKS payload for authentic JWT testing."""

    def __init__(self, *, issuer: str, audience: str = "authenticated", kid: str = "test-kid-1"):
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self.private_key.public_key()
        self.issuer = issuer
        self.audience = audience
        self.kid = kid
        jwk_dict = json.loads(RSAAlgorithm.to_jwk(self.public_key))
        jwk_dict["kid"] = kid
        jwk_dict["use"] = "sig"
        jwk_dict["alg"] = "RS256"
        self.jwks: dict[str, Any] = {"keys": [jwk_dict]}

    def issue_token(
        self,
        *,
        user_id: uuid.UUID,
        email: str,
        aal: str = "aal1",
        iat: int | None = None,
        ttl_seconds: int = 900,
        session_id: str | None = None,
    ) -> str:
        issued_at = int(time.time()) if iat is None else iat
        payload: dict[str, Any] = {
            "sub": str(user_id),
            "email": email,
            "aal": aal,
            "aud": self.audience,
            "iss": self.issuer,
            "iat": issued_at,
            "exp": issued_at + ttl_seconds,
            "session_id": session_id or str(uuid.uuid4()),
        }
        return jwt.encode(
            payload,
            self.private_key,
            algorithm="RS256",
            headers={"kid": self.kid},
        )


@dataclass
class _MockSessionRecord:
    session_id: str
    user_id: uuid.UUID
    email: str
    aal: str
    refresh_token: str
    revoked: bool = False


class FakeSupabaseAuthClient:
    """Stateful in-memory GoTrue simulator supporting multi-device sessions & MFA AAL2.

    Mirrors real GoTrue behavior: refresh tokens are revoked on `logout`, while previously
    issued stateless Access JWTs remain cryptographically valid until `exp`.
    """

    def __init__(self, *, keypair: RSATestKeyPair) -> None:
        self.keypair = keypair
        self.fixed_epoch_seconds: int | None = None
        self.clock_offset_seconds: int = 0
        self.passwords: dict[str, tuple[uuid.UUID, str]] = {}
        self.sessions_by_refresh: dict[str, _MockSessionRecord] = {}
        self.sessions_by_access: dict[str, _MockSessionRecord] = {}
        self.factors_by_user: dict[uuid.UUID, list[MfaFactorInfo]] = {}
        self.challenges: dict[str, tuple[uuid.UUID, str]] = {}
        self.recovery_tokens: dict[str, uuid.UUID] = {}
        self.recorded_redirects: list[str] = []
        self.logout_calls: list[tuple[str, LogoutScope]] = []
        self.on_before_refresh: Callable[[], Awaitable[None]] | None = None

    def now_epoch(self) -> int:
        if self.fixed_epoch_seconds is not None:
            return self.fixed_epoch_seconds
        return int(time.time()) + self.clock_offset_seconds

    def register_user(
        self,
        *,
        user_id: uuid.UUID,
        email: str,
        password: str,
        verified_factor_id: str | None = None,
    ) -> None:
        self.passwords[email.lower()] = (user_id, password)
        if verified_factor_id:
            self.factors_by_user[user_id] = [
                MfaFactorInfo(
                    id=verified_factor_id,
                    factor_type="totp",
                    status="verified",
                    friendly_name="Primary TOTP",
                )
            ]

    def _mint_session(
        self,
        *,
        user_id: uuid.UUID,
        email: str,
        aal: str,
        session_id: str | None = None,
    ) -> AuthSessionTokens:
        sid = session_id or str(uuid.uuid4())
        refresh = f"rt_{secrets.token_urlsafe(24)}"
        access = self.keypair.issue_token(
            user_id=user_id,
            email=email,
            aal=aal,
            iat=self.now_epoch(),
            session_id=sid,
        )
        rec = _MockSessionRecord(
            session_id=sid,
            user_id=user_id,
            email=email,
            aal=aal,
            refresh_token=refresh,
        )
        self.sessions_by_refresh[refresh] = rec
        self.sessions_by_access[access] = rec
        return AuthSessionTokens(
            access_token=access,
            refresh_token=refresh,
            expires_in=900,
            token_type="bearer",  # noqa: S106
            user_id=str(user_id),
            email=email,
        )

    async def sign_in_with_password(self, *, email: str, password: str) -> AuthSessionTokens:
        entry = self.passwords.get(email.lower())
        if entry is None or entry[1] != password:
            raise ProblemError(
                status_code=401,
                code="INVALID_CREDENTIALS",
                title="Authentication failed",
                detail="Invalid email or password.",
            )
        user_id, _ = entry
        return self._mint_session(user_id=user_id, email=email.lower(), aal="aal1")

    async def refresh_session(self, *, refresh_token: str) -> AuthSessionTokens:
        if self.on_before_refresh is not None:
            await self.on_before_refresh()
        rec = self.sessions_by_refresh.get(refresh_token)
        if rec is None or rec.revoked:
            raise ProblemError(
                status_code=401,
                code="REFRESH_FAILED",
                title="Session expired",
                detail="Session could not be refreshed. Please sign in again.",
            )
        rec.revoked = True
        return self._mint_session(
            user_id=rec.user_id,
            email=rec.email,
            aal=rec.aal,
            session_id=rec.session_id,
        )

    async def recover_password(self, *, email: str, redirect_to: str) -> None:
        self.recorded_redirects.append(redirect_to)

    async def verify_recovery_token(self, *, token_hash: str) -> AuthSessionTokens:
        user_id = self.recovery_tokens.get(token_hash)
        if user_id is None:
            raise ProblemError(
                status_code=400,
                code="INVALID_RECOVERY_TOKEN",
                title="Invalid recovery token",
                detail="Recovery token is invalid.",
            )
        email = next(em for em, (uid, _) in self.passwords.items() if uid == user_id)
        return self._mint_session(user_id=user_id, email=email, aal="aal1")

    async def update_password(self, *, access_token: str, new_password: str) -> None:
        rec = self.sessions_by_access.get(access_token)
        if rec is None:
            raise ProblemError(
                status_code=401,
                code="INVALID_SESSION",
                title="Invalid session",
                detail="Session not found.",
            )
        self.passwords[rec.email.lower()] = (rec.user_id, new_password)

    async def list_mfa_factors(self, *, access_token: str) -> list[MfaFactorInfo]:
        rec = self.sessions_by_access.get(access_token)
        if rec is None:
            raise ProblemError(
                status_code=401,
                code="INVALID_SESSION",
                title="Invalid session",
                detail="Session not found.",
            )
        return list(self.factors_by_user.get(rec.user_id, []))

    async def enroll_totp(self, *, access_token: str, friendly_name: str) -> MfaEnrollResult:
        rec = self.sessions_by_access[access_token]
        fid = f"fac_{secrets.token_hex(6)}"
        self.factors_by_user.setdefault(rec.user_id, []).append(
            MfaFactorInfo(
                id=fid, factor_type="totp", status="unverified", friendly_name=friendly_name
            )
        )
        return MfaEnrollResult(
            factor_id=fid,
            factor_type="totp",
            qr_code="<svg>qr</svg>",
            secret="JBSWY3DPEHPK3PXP",  # noqa: S106
            uri=f"otpauth://totp/ClinicSphere:{rec.email}?secret=JBSWY3DPEHPK3PXP",
        )

    async def challenge_mfa(self, *, access_token: str, factor_id: str) -> MfaChallengeResult:
        rec = self.sessions_by_access[access_token]
        cid = f"chl_{secrets.token_hex(6)}"
        self.challenges[cid] = (rec.user_id, factor_id)
        return MfaChallengeResult(challenge_id=cid, expires_at=self.now_epoch() + 300)

    async def verify_mfa(
        self, *, access_token: str, factor_id: str, challenge_id: str, code: str
    ) -> AuthSessionTokens:
        rec = self.sessions_by_access[access_token]
        entry = self.challenges.get(challenge_id)
        if entry is None or entry != (rec.user_id, factor_id) or code != "123456":
            raise ProblemError(
                status_code=401,
                code="MFA_INVALID_CODE",
                title="Invalid verification code",
                detail="Invalid TOTP verification code.",
            )
        updated: list[MfaFactorInfo] = []
        for f in self.factors_by_user.get(rec.user_id, []):
            if f.id == factor_id:
                updated.append(
                    MfaFactorInfo(
                        id=f.id,
                        factor_type=f.factor_type,
                        status="verified",
                        friendly_name=f.friendly_name,
                    )
                )
            else:
                updated.append(f)
        self.factors_by_user[rec.user_id] = updated
        rec.revoked = True
        return self._mint_session(
            user_id=rec.user_id,
            email=rec.email,
            aal="aal2",
            session_id=rec.session_id,
        )

    async def unenroll_mfa(self, *, access_token: str, factor_id: str) -> None:
        rec = self.sessions_by_access[access_token]
        self.factors_by_user[rec.user_id] = [
            f for f in self.factors_by_user.get(rec.user_id, []) if f.id != factor_id
        ]

    async def logout(self, *, access_token: str, scope: LogoutScope) -> None:
        rec = self.sessions_by_access.get(access_token)
        if rec is None:
            return
        self.logout_calls.append((rec.session_id, scope))
        for sess in self.sessions_by_refresh.values():
            if sess.user_id != rec.user_id:
                continue
            if scope == "global":
                sess.revoked = True
            elif scope == "local" and sess.session_id == rec.session_id:
                sess.revoked = True
            elif scope == "others" and sess.session_id != rec.session_id:
                sess.revoked = True


@dataclass(slots=True)
class SyntheticClinic:
    id: uuid.UUID
    slug: str
    clinic_code: str
    name: str
    status: str = "active"
    legal_name: str | None = None
    city: str = "Bengaluru"
    state: str = "Karnataka"
    timezone: str = "Asia/Kolkata"
    default_locale: str = "en"
    dpa_accepted_at: datetime | None = None
    dpa_version: str | None = None


@dataclass(slots=True)
class SyntheticMembership:
    id: uuid.UUID
    clinic_id: uuid.UUID
    user_id: uuid.UUID
    status: str = "active"
    auth_version: int = 1
    access_revoked_at: datetime | None = None
    joined_at: datetime = datetime(2026, 1, 1, tzinfo=UTC)
    suspended_at: datetime | None = None
    suspension_reason: str | None = None
    roles: set[str] | None = None


class InMemoryAuthRepository:
    """Synthetic in-memory repo with per-user asyncio.Lock simulating PG16 FOR UPDATE."""

    def __init__(self) -> None:
        self.users: dict[uuid.UUID, AuthUserState] = {}
        self.clinics: dict[uuid.UUID, SyntheticClinic] = {}
        self.memberships: dict[tuple[uuid.UUID, uuid.UUID], SyntheticMembership] = {}
        self._locks: dict[uuid.UUID, asyncio.Lock] = {}
        self.on_before_commit_lock: Callable[[], Awaitable[None]] | None = None

    def _lock_for(self, user_id: uuid.UUID) -> asyncio.Lock:
        lock = self._locks.get(user_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[user_id] = lock
        return lock

    def seed_clinic(self, clinic: SyntheticClinic) -> SyntheticClinic:
        self.clinics[clinic.id] = clinic
        return clinic

    def seed_membership(
        self,
        *,
        clinic_id: uuid.UUID,
        user_id: uuid.UUID,
        roles: set[str] | tuple[str, ...] = ("doctor",),
        status: str = "active",
        membership_id: uuid.UUID | None = None,
    ) -> SyntheticMembership:
        if clinic_id not in self.clinics:
            short = clinic_id.hex[:6]
            self.clinics[clinic_id] = SyntheticClinic(
                id=clinic_id,
                slug=f"clinic-{short}",
                clinic_code=f"CS{short.upper()}",
                name=f"Synthetic Clinic {short.upper()}",
            )
        rec = SyntheticMembership(
            id=membership_id or generate_uuid7(),
            clinic_id=clinic_id,
            user_id=user_id,
            status=status,
            roles=set(roles),
        )
        self.memberships[(clinic_id, user_id)] = rec
        return rec

    def seed_user(
        self,
        state: AuthUserState,
        *,
        clinic_ids: set[uuid.UUID] | None = None,
        default_roles: tuple[str, ...] = ("doctor",),
    ) -> None:
        self.users[state.user_id] = state
        for cid in clinic_ids or set():
            self.seed_membership(clinic_id=cid, user_id=state.user_id, roles=default_roles)

    def suspend_membership(self, user_id: uuid.UUID, clinic_id: uuid.UUID) -> None:
        rec = self.memberships.get((clinic_id, user_id))
        if rec is not None:
            rec.status = "suspended"
            rec.auth_version += 1
            rec.access_revoked_at = datetime.now(UTC)
            rec.suspended_at = rec.access_revoked_at

    def _is_active_member_sync(self, user_id: uuid.UUID, clinic_id: uuid.UUID) -> bool:
        rec = self.memberships.get((clinic_id, user_id))
        clinic = self.clinics.get(clinic_id)
        return (
            rec is not None
            and clinic is not None
            and rec.status == "active"
            and clinic.status == "active"
        )

    async def get_user_state(
        self, *, user_id: uuid.UUID, request_id: str
    ) -> AuthUserState | None:
        _ = request_id
        st = self.users.get(user_id)
        return copy.copy(st) if st is not None else None

    async def is_active_member_of_clinic(
        self, *, user_id: uuid.UUID, clinic_id: uuid.UUID, request_id: str
    ) -> bool:
        _ = request_id
        return self._is_active_member_sync(user_id, clinic_id)

    async def list_user_memberships(
        self, *, user_id: uuid.UUID, request_id: str
    ) -> list[UserClinicMembershipSummary]:
        _ = request_id
        items: list[UserClinicMembershipSummary] = []
        for (cid, uid), rec in self.memberships.items():
            if uid != user_id:
                continue
            clinic = self.clinics.get(cid)
            if clinic is None:
                continue
            items.append(
                UserClinicMembershipSummary(
                    membership_id=rec.id,
                    clinic_id=clinic.id,
                    clinic_slug=clinic.slug,
                    clinic_code=clinic.clinic_code,
                    clinic_name=clinic.name,
                    clinic_status=clinic.status,
                    membership_status=rec.status,
                    auth_version=rec.auth_version,
                    role_codes=tuple(sorted(rec.roles or set())),
                )
            )
        items.sort(key=lambda x: x.clinic_name)
        return items

    async def get_clinic_membership_context(
        self, *, user_id: uuid.UUID, clinic_id: uuid.UUID, request_id: str
    ) -> ActiveClinicMembershipContext | None:
        _ = request_id
        rec = self.memberships.get((clinic_id, user_id))
        clinic = self.clinics.get(clinic_id)
        if rec is None or clinic is None:
            return None
        return ActiveClinicMembershipContext(
            clinic_id=clinic.id,
            clinic_slug=clinic.slug,
            clinic_code=clinic.clinic_code,
            clinic_name=clinic.name,
            clinic_status=clinic.status,
            membership_id=rec.id,
            membership_status=rec.status,
            auth_version=rec.auth_version,
            role_codes=tuple(sorted(rec.roles or set())),
        )

    async def set_sessions_revoked_before(
        self,
        *,
        user_id: uuid.UUID,
        revoked_at: datetime,
        request_id: str,
        bump_clinic_session_version: bool = True,
    ) -> AuthUserState | None:
        _ = request_id
        async with self._lock_for(user_id):
            st = self.users.get(user_id)
            if st is None:
                return None
            st.sessions_revoked_before = revoked_at
            if bump_clinic_session_version:
                st.active_clinic_session_version += 1
            return copy.copy(st)

    async def mark_mfa_verified(
        self, *, user_id: uuid.UUID, verified_at: datetime, request_id: str
    ) -> None:
        _ = request_id
        async with self._lock_for(user_id):
            st = self.users.get(user_id)
            if st is not None:
                st.mfa_last_verified_at = verified_at

    async def commit_active_clinic_switch(
        self,
        *,
        user_id: uuid.UUID,
        target_clinic_id: uuid.UUID,
        expected_version: int,
        switched_at: datetime,
        request_id: str,
    ) -> ClinicSwitchCommitResult:
        _ = request_id
        if self.on_before_commit_lock is not None:
            await self.on_before_commit_lock()
        async with self._lock_for(user_id):
            st = self.users.get(user_id)
            if st is None or st.status != "active":
                raise RepositoryAccountInactiveError("Account is not active.")
            if st.active_clinic_session_version != expected_version:
                raise RepositoryConcurrentSwitchError("Clinic session version superseded.")
            if not self._is_active_member_sync(user_id, target_clinic_id):
                raise RepositoryMembershipRequiredError("Target clinic membership inactive.")
            if st.active_clinic_id == target_clinic_id:
                return ClinicSwitchCommitResult(state=copy.copy(st), switched=False)

            st.active_clinic_id = target_clinic_id
            st.active_clinic_session_version = expected_version + 1
            st.active_clinic_switched_at = switched_at
            return ClinicSwitchCommitResult(state=copy.copy(st), switched=True)

    async def verify_or_rollback_post_switch(
        self,
        *,
        user_id: uuid.UUID,
        target_clinic_id: uuid.UUID,
        committed_version: int,
        request_id: str,
    ) -> AuthUserState:
        _ = request_id
        async with self._lock_for(user_id):
            st = self.users.get(user_id)
            if st is None or st.status != "active":
                raise RepositoryAccountInactiveError("Account is not active.")
            if (
                st.active_clinic_session_version != committed_version
                or st.active_clinic_id != target_clinic_id
            ):
                raise RepositoryConcurrentSwitchError("Clinic switch superseded mid-flight.")
            if not self._is_active_member_sync(user_id, target_clinic_id):
                st.active_clinic_id = None
                st.active_clinic_session_version += 1
                raise RepositoryMembershipRequiredError(
                    "Clinic membership was suspended during switch."
                )
            return copy.copy(st)

    async def update_profile(
        self,
        *,
        user_id: uuid.UUID,
        full_name: str | None,
        preferred_locale: str | None,
        timezone: str | None,
        request_id: str,
    ) -> AuthUserState:
        _ = request_id
        async with self._lock_for(user_id):
            st = self.users[user_id]
            if full_name is not None:
                st.full_name = full_name.strip()
            if preferred_locale is not None:
                st.preferred_locale = preferred_locale
            if timezone is not None:
                st.timezone = timezone.strip()
            return copy.copy(st)


class InMemoryTenantRepository:
    """Synthetic in-memory tenant repo sharing state with `InMemoryAuthRepository`."""

    def __init__(self, auth_repo: InMemoryAuthRepository) -> None:
        self._auth = auth_repo
        self._clinic_locks: dict[uuid.UUID, asyncio.Lock] = {}
        self.on_before_clinic_lock: Callable[[], Awaitable[None]] | None = None

    def _clinic_lock(self, clinic_id: uuid.UUID) -> asyncio.Lock:
        lock = self._clinic_locks.get(clinic_id)
        if lock is None:
            lock = asyncio.Lock()
            self._clinic_locks[clinic_id] = lock
        return lock

    async def get_clinic_profile(
        self, *, tenant: TenantPrincipal, request_id: str
    ) -> ClinicProfileRecord | None:
        _ = request_id
        cl = self._auth.clinics.get(tenant.clinic_id)
        if cl is None:
            return None
        return ClinicProfileRecord(
            id=cl.id,
            slug=cl.slug,
            clinic_code=cl.clinic_code,
            name=cl.name,
            legal_name=cl.legal_name,
            city=cl.city,
            state=cl.state,
            timezone=cl.timezone,
            default_locale=cl.default_locale,
            status=cl.status,
            dpa_accepted_at=cl.dpa_accepted_at,
            dpa_version=cl.dpa_version,
        )

    async def list_clinic_members(
        self, *, tenant: TenantPrincipal, request_id: str
    ) -> list[ClinicMemberRecord]:
        _ = request_id
        records: list[ClinicMemberRecord] = []
        for (cid, uid), rec in self._auth.memberships.items():
            if cid != tenant.clinic_id:
                continue
            user = self._auth.users.get(uid)
            if user is None:
                continue
            records.append(
                ClinicMemberRecord(
                    membership_id=rec.id,
                    clinic_id=rec.clinic_id,
                    user_id=user.user_id,
                    email=user.email,
                    full_name=user.full_name,
                    status=rec.status,
                    auth_version=rec.auth_version,
                    access_revoked_at=rec.access_revoked_at,
                    joined_at=rec.joined_at,
                    suspended_at=rec.suspended_at,
                    suspension_reason=rec.suspension_reason,
                    role_codes=tuple(sorted(rec.roles or set())),
                )
            )
        records.sort(key=lambda r: r.full_name)
        return records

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
        _ = request_id
        if self.on_before_clinic_lock is not None:
            await self.on_before_clinic_lock()
        async with self._clinic_lock(tenant.clinic_id):
            caller_membership_id = tenant.clinic_ctx.membership_id
            caller = next(
                (
                    rec
                    for (cid, _), rec in self._auth.memberships.items()
                    if cid == tenant.clinic_id and rec.id == caller_membership_id
                ),
                None,
            )
            if caller is None or caller.status != "active":
                raise ProblemError(
                    status_code=403,
                    code="CLINIC_MEMBERSHIP_REQUIRED",
                    title="Active clinic membership required",
                    detail="Your membership in this clinic is no longer active.",
                )
            caller_roles = tuple(sorted(caller.roles or set()))
            if "staff:members:manage" not in resolve_permissions_for_roles(caller_roles):
                raise ProblemError(
                    status_code=403,
                    code="INSUFFICIENT_PERMISSION",
                    title="Insufficient permissions",
                    detail="Missing required clinic permission 'staff:members:manage'.",
                )

            target = next(
                (
                    rec
                    for (cid, _), rec in self._auth.memberships.items()
                    if cid == tenant.clinic_id and rec.id == membership_id
                ),
                None,
            )
            if target is None:
                raise ProblemError(
                    status_code=404,
                    code="MEMBER_NOT_FOUND",
                    title="Member not found",
                    detail="No clinic membership matches the requested ID in this clinic.",
                )

            current_roles = set(target.roles or set())
            target_roles = set(role_codes) if role_codes is not None else set(current_roles)
            target_status = status if status is not None else target.status
            caller_is_owner = "clinic_owner" in caller_roles

            if not caller_is_owner and (
                "clinic_owner" in current_roles or "clinic_owner" in target_roles
            ):
                raise ProblemError(
                    status_code=403,
                    code="OWNER_ROLE_PROTECTED",
                    title="Clinic owner role protected",
                    detail="Only a clinic owner can modify or assign clinic owner memberships.",
                )

            was_active_owner = target.status == "active" and "clinic_owner" in current_roles
            remains_active_owner = target_status == "active" and "clinic_owner" in target_roles
            if was_active_owner and not remains_active_owner:
                other_owners = sum(
                    1
                    for (cid, _), rec in self._auth.memberships.items()
                    if cid == tenant.clinic_id
                    and rec.id != target.id
                    and rec.status == "active"
                    and "clinic_owner" in (rec.roles or set())
                )
                if other_owners < 1:
                    raise ProblemError(
                        status_code=409,
                        code="LAST_CLINIC_OWNER_PROTECTED",
                        title="Cannot remove last clinic owner",
                        detail="Assign another active clinic owner before modifying this one.",
                    )

            now = datetime.now(UTC)
            if status is not None:
                target.status = status
                if status in {"suspended", "revoked"}:
                    target.access_revoked_at = now
                    target.suspended_at = now
                    target.suspension_reason = (
                        suspension_reason.strip() if suspension_reason else None
                    )
                elif status == "active":
                    target.suspended_at = None
                    target.suspension_reason = None

            if role_codes is not None:
                target.roles = set(target_roles)

            target.auth_version += 1
            user = self._auth.users[target.user_id]
            return ClinicMemberRecord(
                membership_id=target.id,
                clinic_id=target.clinic_id,
                user_id=user.user_id,
                email=user.email,
                full_name=user.full_name,
                status=target.status,
                auth_version=target.auth_version,
                access_revoked_at=target.access_revoked_at,
                joined_at=target.joined_at,
                suspended_at=target.suspended_at,
                suspension_reason=target.suspension_reason,
                role_codes=tuple(sorted(target.roles or set())),
            )


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    return Settings(
        app_env="test",
        allowed_origins="http://localhost:5173",
        refresh_cookie_secure=False,
        refresh_cookie_samesite="strict",
        password_reset_redirect_url="http://localhost:5173/auth/reset-callback",  # noqa: S106
        supabase_url="https://synthetic-test.supabase.co",
        supabase_anon_key="synthetic_anon_key",
        supabase_service_role_key="synthetic_service_role_key",
        session_binding_secret="test_only_binding_secret_with_at_least_32_characters_012345",  # noqa: S106
        trusted_proxy_ips="172.30.20.2",
        rate_limit_db_path=str(tmp_path / "test_ratelimit.db"),
    )


@pytest.fixture
def rsa_keypair(test_settings: Settings) -> RSATestKeyPair:
    return RSATestKeyPair(
        issuer=f"{test_settings.supabase_url.rstrip('/')}/auth/v1",
        audience=test_settings.supabase_jwt_audience,
    )


@pytest.fixture
def jwt_verifier(test_settings: Settings, rsa_keypair: RSATestKeyPair) -> JWKSJwtVerifier:
    return JWKSJwtVerifier(settings=test_settings, static_jwks=rsa_keypair.jwks)


@pytest.fixture
def session_binding_manager(test_settings: Settings) -> SessionBindingManager:
    return SessionBindingManager(secret=test_settings.session_binding_secret)


@pytest.fixture
def rate_limiter(test_settings: Settings) -> SQLiteWALRateLimiter:
    return SQLiteWALRateLimiter(db_path=test_settings.rate_limit_db_path)


def make_synthetic_user_state(
    *,
    user_id: uuid.UUID,
    email: str,
    full_name: str = "Dr. Synthetic One",
    mfa_enforced_by_role: bool = True,
    is_platform_admin: bool = False,
    active_clinic_id: uuid.UUID | None = None,
) -> AuthUserState:
    return AuthUserState(
        user_id=user_id,
        email=email,
        status="active",
        is_platform_admin=is_platform_admin,
        full_name=full_name,
        preferred_locale="en",
        timezone="Asia/Kolkata",
        avatar_storage_path=None,
        mfa_enforced_by_role=mfa_enforced_by_role,
        mfa_last_verified_at=None,
        sessions_revoked_before=None,
        active_clinic_id=active_clinic_id,
        active_clinic_session_version=0,
        active_clinic_switched_at=None,
        idle_timeout_minutes=20,
    )
