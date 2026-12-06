"""Asymmetric JWKS JWT verifier with RAM TTL cache & unknown-kid refresh cooldown.

Security invariants (ADR-05 / ADR-08 / CS-V2-001):
- Strictly permits asymmetric algorithms ONLY (`RS256`, `ES256`). Rejects `none` and `HS*`.
- Caches JWKS in process RAM (`supabase_jwks_cache_ttl_seconds`, default 900s).
- Enforces a 60-second cooldown on forced refreshes triggered by unknown `kid` values to prevent
  unauthenticated JWKS fetch amplification / DoS.
- Extracts `sub`, `iat`, `exp`, `aal`, `email`, and optional `session_id` claims.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx
import jwt
from jwt import InvalidTokenError, PyJWK

from app.core.config import Settings
from app.core.errors import ProblemError
from app.core.logging import get_logger

logger = get_logger(__name__)

ALLOWED_JWT_ALGORITHMS: tuple[str, ...] = ("RS256", "ES256")
UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS = 60.0


@dataclass(frozen=True, slots=True)
class VerifiedTokenClaims:
    user_id: uuid.UUID
    email: str | None
    aal: str  # "aal1" | "aal2"
    iat: datetime
    exp: datetime
    session_id: str | None = None


class JWKSJwtVerifier:
    """Verifies Supabase asymmetric Access JWTs using RAM-cached JWKS."""

    def __init__(
        self,
        *,
        settings: Settings,
        static_jwks: dict[str, Any] | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self.jwks_url = f"{settings.supabase_url.rstrip('/')}/auth/v1/.well-known/jwks.json"
        self.expected_issuer = f"{settings.supabase_url.rstrip('/')}/auth/v1"
        self.expected_audience = settings.supabase_jwt_audience
        self._http_client = http_client

        self._lock = asyncio.Lock()
        self._keys_by_kid: dict[str, PyJWK] = {}
        self._fetched_at: float = 0.0
        self._last_forced_refresh_at: float = 0.0
        self._is_static = static_jwks is not None

        if static_jwks is not None:
            self._load_jwks_dict(static_jwks)

    def _load_jwks_dict(self, jwks_payload: dict[str, Any]) -> None:
        loaded: dict[str, PyJWK] = {}
        for key_data in jwks_payload.get("keys", []):
            kid = key_data.get("kid")
            if not kid:
                continue
            loaded[str(kid)] = PyJWK.from_dict(key_data)
        self._keys_by_kid = loaded
        self._fetched_at = time.monotonic()

    async def _fetch_remote_jwks(self) -> None:
        timeout = httpx.Timeout(connect=3.0, read=5.0, write=5.0, pool=3.0)
        if self._http_client is not None:
            resp = await self._http_client.get(self.jwks_url, timeout=timeout)
            resp.raise_for_status()
            self._load_jwks_dict(resp.json())
            return

        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(self.jwks_url)
            resp.raise_for_status()
            self._load_jwks_dict(resp.json())

    async def _get_signing_key(self, kid: str) -> PyJWK | None:
        now = time.monotonic()
        cache_expired = (
            not self._is_static
            and (now - self._fetched_at) >= self.settings.supabase_jwks_cache_ttl_seconds
        )
        key = self._keys_by_kid.get(kid)
        if key is not None and not cache_expired:
            return key

        if self._is_static:
            return key

        async with self._lock:
            now = time.monotonic()
            key = self._keys_by_kid.get(kid)
            cache_expired = (
                now - self._fetched_at
            ) >= self.settings.supabase_jwks_cache_ttl_seconds
            if key is not None and not cache_expired:
                return key

            if (
                not cache_expired
                and key is None
                and (now - self._last_forced_refresh_at) < UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS
            ):
                logger.warning("jwks_unknown_kid_cooldown_active")
                return None

            try:
                if not cache_expired and key is None:
                    self._last_forced_refresh_at = now
                await self._fetch_remote_jwks()
            except Exception:
                logger.error("jwks_fetch_failed")
                return self._keys_by_kid.get(kid)
            return self._keys_by_kid.get(kid)

    async def verify_access_token(self, token: str) -> VerifiedTokenClaims:
        try:
            header = jwt.get_unverified_header(token)
        except InvalidTokenError as exc:
            raise ProblemError(
                status_code=401,
                code="INVALID_TOKEN",
                title="Authentication required",
                detail="Access token header is invalid.",
            ) from exc

        alg = str(header.get("alg", ""))
        if alg not in ALLOWED_JWT_ALGORITHMS:
            raise ProblemError(
                status_code=401,
                code="INVALID_TOKEN_ALGORITHM",
                title="Authentication required",
                detail="Unsupported token signature algorithm.",
            )

        kid = header.get("kid")
        if not kid:
            raise ProblemError(
                status_code=401,
                code="INVALID_TOKEN",
                title="Authentication required",
                detail="Access token is missing key identifier.",
            )

        signing_key = await self._get_signing_key(str(kid))
        if signing_key is None:
            raise ProblemError(
                status_code=401,
                code="INVALID_TOKEN",
                title="Authentication required",
                detail="Access token signing key is unknown or expired.",
            )

        try:
            payload = jwt.decode(
                token,
                key=signing_key.key,
                algorithms=list(ALLOWED_JWT_ALGORITHMS),
                audience=self.expected_audience,
                issuer=self.expected_issuer,
                options={"require": ["sub", "exp", "iat", "aud", "iss"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise ProblemError(
                status_code=401,
                code="TOKEN_EXPIRED",
                title="Session expired",
                detail="Access token has expired. Refresh your session.",
            ) from exc
        except InvalidTokenError as exc:
            raise ProblemError(
                status_code=401,
                code="INVALID_TOKEN",
                title="Authentication required",
                detail="Access token verification failed.",
            ) from exc

        try:
            user_id = uuid.UUID(str(payload["sub"]))
            iat_dt = datetime.fromtimestamp(float(payload["iat"]), tz=UTC)
            exp_dt = datetime.fromtimestamp(float(payload["exp"]), tz=UTC)
        except (KeyError, TypeError, ValueError) as exc:
            raise ProblemError(
                status_code=401,
                code="INVALID_TOKEN_CLAIMS",
                title="Authentication required",
                detail="Access token contains malformed identity claims.",
            ) from exc

        aal_raw = str(payload.get("aal") or "aal1")
        aal = aal_raw if aal_raw in {"aal1", "aal2"} else "aal1"
        email = payload.get("email")
        session_id = payload.get("session_id")
        return VerifiedTokenClaims(
            user_id=user_id,
            email=str(email) if email is not None else None,
            aal=aal,
            iat=iat_dt,
            exp=exp_dt,
            session_id=str(session_id) if session_id is not None else None,
        )
