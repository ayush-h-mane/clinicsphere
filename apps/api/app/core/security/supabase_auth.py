"""Server-side Supabase Auth (GoTrue) HTTP proxy adapter (ADR-05 & ADR-08).

All browser authentication flows route exclusively through FastAPI -> GoTrue `/auth/v1/*`:
- Browser NEVER calls Supabase directly and NEVER holds `service_role` or `refresh_token`.
- Password recovery ALWAYS injects server-owned `settings.password_reset_redirect_url`.
- Supports verified GoTrue endpoints: password grant, refresh grant, recover, verify, user update,
  MFA TOTP factor list/enroll/challenge/verify/unenroll, and logout (`local|global|others`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, Protocol

import httpx

from app.core.config import Settings
from app.core.errors import ProblemError
from app.core.logging import get_logger

logger = get_logger(__name__)

LogoutScope = Literal["local", "global", "others"]


@dataclass(frozen=True, slots=True)
class AuthSessionTokens:
    access_token: str
    refresh_token: str
    expires_in: int
    token_type: str
    user_id: str
    email: str | None = None


@dataclass(frozen=True, slots=True)
class MfaFactorInfo:
    id: str
    factor_type: str
    status: str
    friendly_name: str | None = None


@dataclass(frozen=True, slots=True)
class MfaEnrollResult:
    factor_id: str
    factor_type: str
    qr_code: str
    secret: str
    uri: str


@dataclass(frozen=True, slots=True)
class MfaChallengeResult:
    challenge_id: str
    expires_at: int


class SupabaseAuthClient(Protocol):
    """Contract for server-side Supabase Auth GoTrue proxy operations."""

    async def sign_in_with_password(self, *, email: str, password: str) -> AuthSessionTokens: ...

    async def refresh_session(self, *, refresh_token: str) -> AuthSessionTokens: ...

    async def recover_password(self, *, email: str, redirect_to: str) -> None: ...

    async def verify_recovery_token(self, *, token_hash: str) -> AuthSessionTokens: ...

    async def update_password(self, *, access_token: str, new_password: str) -> None: ...

    async def list_mfa_factors(self, *, access_token: str) -> list[MfaFactorInfo]: ...

    async def enroll_totp(
        self, *, access_token: str, friendly_name: str
    ) -> MfaEnrollResult: ...

    async def challenge_mfa(
        self, *, access_token: str, factor_id: str
    ) -> MfaChallengeResult: ...

    async def verify_mfa(
        self, *, access_token: str, factor_id: str, challenge_id: str, code: str
    ) -> AuthSessionTokens: ...

    async def unenroll_mfa(self, *, access_token: str, factor_id: str) -> None: ...

    async def logout(self, *, access_token: str, scope: LogoutScope) -> None: ...


class HttpxSupabaseAuthClient:
    """Production async HTTP adapter targeting Supabase GoTrue `/auth/v1/*`."""

    def __init__(
        self,
        *,
        settings: Settings,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self.base_url = f"{settings.supabase_url.rstrip('/')}/auth/v1"
        self._http_client = http_client
        self._timeout = httpx.Timeout(connect=3.0, read=8.0, write=8.0, pool=3.0)

    def _base_headers(self, access_token: str | None = None) -> dict[str, str]:
        headers = {
            "apikey": self.settings.supabase_anon_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if access_token:
            headers["Authorization"] = f"Bearer {access_token}"
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        access_token: str | None = None,
    ) -> httpx.Response:
        url = f"{self.base_url}{path}"
        headers = self._base_headers(access_token)
        try:
            if self._http_client is not None:
                return await self._http_client.request(
                    method,
                    url,
                    params=params,
                    json=json_body,
                    headers=headers,
                    timeout=self._timeout,
                )
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                return await client.request(
                    method,
                    url,
                    params=params,
                    json=json_body,
                    headers=headers,
                )
        except httpx.HTTPError as exc:
            logger.error("supabase_auth_upstream_error", path=path, error_type=type(exc).__name__)
            raise ProblemError(
                status_code=503,
                code="AUTH_PROVIDER_UNAVAILABLE",
                title="Authentication service unavailable",
                detail="Unable to reach authentication service. Retry shortly.",
            ) from exc

    @staticmethod
    def _parse_session(data: dict[str, Any]) -> AuthSessionTokens:
        user_obj = data.get("user") or {}
        access_token = data.get("access_token")
        refresh_token = data.get("refresh_token")
        user_id = user_obj.get("id")
        if not access_token or not refresh_token or not user_id:
            raise ProblemError(
                status_code=502,
                code="AUTH_PROVIDER_MALFORMED_RESPONSE",
                title="Authentication error",
                detail="Unexpected response from authentication provider.",
            )
        return AuthSessionTokens(
            access_token=str(access_token),
            refresh_token=str(refresh_token),
            expires_in=int(data.get("expires_in", 900)),
            token_type=str(data.get("token_type", "bearer")),
            user_id=str(user_id),
            email=str(user_obj["email"]) if user_obj.get("email") else None,
        )

    async def sign_in_with_password(self, *, email: str, password: str) -> AuthSessionTokens:
        resp = await self._request(
            "POST",
            "/token",
            params={"grant_type": "password"},
            json_body={"email": email, "password": password},
        )
        if resp.status_code >= 400:
            # Uniform 401 prevents account enumeration
            raise ProblemError(
                status_code=401,
                code="INVALID_CREDENTIALS",
                title="Authentication failed",
                detail="Invalid email or password.",
            )
        return self._parse_session(resp.json())

    async def refresh_session(self, *, refresh_token: str) -> AuthSessionTokens:
        resp = await self._request(
            "POST",
            "/token",
            params={"grant_type": "refresh_token"},
            json_body={"refresh_token": refresh_token},
        )
        if resp.status_code >= 400:
            raise ProblemError(
                status_code=401,
                code="REFRESH_FAILED",
                title="Session expired",
                detail="Session could not be refreshed. Please sign in again.",
            )
        return self._parse_session(resp.json())

    async def recover_password(self, *, email: str, redirect_to: str) -> None:
        # Defense in depth: strictly enforce server-owned redirect URL even inside adapter
        if redirect_to != self.settings.password_reset_redirect_url:
            raise ProblemError(
                status_code=400,
                code="INVALID_REDIRECT_URL",
                title="Invalid password recovery configuration",
                detail="Password reset redirect URL must match server configuration.",
            )
        await self._request(
            "POST",
            "/recover",
            params={"redirect_to": redirect_to},
            json_body={"email": email},
        )

    async def verify_recovery_token(self, *, token_hash: str) -> AuthSessionTokens:
        resp = await self._request(
            "POST",
            "/verify",
            json_body={"type": "recovery", "token_hash": token_hash},
        )
        if resp.status_code >= 400:
            raise ProblemError(
                status_code=400,
                code="INVALID_RECOVERY_TOKEN",
                title="Invalid or expired recovery link",
                detail="The password recovery token is invalid or has expired.",
            )
        return self._parse_session(resp.json())

    async def update_password(self, *, access_token: str, new_password: str) -> None:
        resp = await self._request(
            "PUT",
            "/user",
            json_body={"password": new_password},
            access_token=access_token,
        )
        if resp.status_code >= 400:
            raise ProblemError(
                status_code=400,
                code="PASSWORD_UPDATE_FAILED",
                title="Password update rejected",
                detail="Unable to update password. Verify policy requirements and retry.",
            )

    async def list_mfa_factors(self, *, access_token: str) -> list[MfaFactorInfo]:
        resp = await self._request("GET", "/user", access_token=access_token)
        if resp.status_code >= 400:
            raise ProblemError(
                status_code=401,
                code="INVALID_SESSION",
                title="Authentication required",
                detail="Unable to inspect MFA status for this session.",
            )
        raw_factors = resp.json().get("factors") or []
        return [
            MfaFactorInfo(
                id=str(f["id"]),
                factor_type=str(f.get("factor_type", "totp")),
                status=str(f.get("status", "unverified")),
                friendly_name=f.get("friendly_name"),
            )
            for f in raw_factors
            if "id" in f
        ]

    async def enroll_totp(self, *, access_token: str, friendly_name: str) -> MfaEnrollResult:
        resp = await self._request(
            "POST",
            "/factors",
            json_body={"factor_type": "totp", "friendly_name": friendly_name},
            access_token=access_token,
        )
        if resp.status_code >= 400:
            raise ProblemError(
                status_code=400,
                code="MFA_ENROLL_FAILED",
                title="MFA enrollment failed",
                detail="Could not enroll authenticator factor.",
            )
        data = resp.json()
        totp = data.get("totp") or {}
        return MfaEnrollResult(
            factor_id=str(data["id"]),
            factor_type=str(data.get("factor_type", "totp")),
            qr_code=str(totp.get("qr_code", "")),
            secret=str(totp.get("secret", "")),
            uri=str(totp.get("uri", "")),
        )

    async def challenge_mfa(self, *, access_token: str, factor_id: str) -> MfaChallengeResult:
        resp = await self._request(
            "POST",
            f"/factors/{factor_id}/challenge",
            json_body={},
            access_token=access_token,
        )
        if resp.status_code >= 400:
            raise ProblemError(
                status_code=400,
                code="MFA_CHALLENGE_FAILED",
                title="MFA challenge failed",
                detail="Unable to issue MFA challenge for the requested factor.",
            )
        data = resp.json()
        return MfaChallengeResult(
            challenge_id=str(data["id"]),
            expires_at=int(data.get("expires_at", 0)),
        )

    async def verify_mfa(
        self, *, access_token: str, factor_id: str, challenge_id: str, code: str
    ) -> AuthSessionTokens:
        resp = await self._request(
            "POST",
            f"/factors/{factor_id}/verify",
            json_body={"challenge_id": challenge_id, "code": code},
            access_token=access_token,
        )
        if resp.status_code >= 400:
            raise ProblemError(
                status_code=401,
                code="MFA_INVALID_CODE",
                title="Invalid verification code",
                detail="The MFA verification code is invalid or expired.",
            )
        return self._parse_session(resp.json())

    async def unenroll_mfa(self, *, access_token: str, factor_id: str) -> None:
        resp = await self._request(
            "DELETE",
            f"/factors/{factor_id}",
            access_token=access_token,
        )
        if resp.status_code >= 400:
            raise ProblemError(
                status_code=400,
                code="MFA_UNENROLL_FAILED",
                title="MFA removal failed",
                detail="Unable to remove the specified MFA factor.",
            )

    async def logout(self, *, access_token: str, scope: LogoutScope) -> None:
        resp = await self._request(
            "POST",
            "/logout",
            params={"scope": scope},
            access_token=access_token,
        )
        if resp.status_code >= 400 and resp.status_code != 401:
            logger.warning("supabase_logout_non_2xx", scope=scope, status_code=resp.status_code)
