"""FastAPI-signed, access-token-bound Clinic Session Binding (Owner-modified ADR-03).

Why this exists (and what Supabase GoTrue does vs. does NOT do):
- Real Supabase Auth (GoTrue) issues stateless RS256/ES256 Access JWTs with integer-second `iat`
  and CANNOT retroactively revoke already-issued Access JWTs before `exp`.
- Comparing `jwt.iat < active_clinic_switched_at` is unsafe because JWT `iat` has second-level
  precision: tokens issued in the same second as a switch (or across rapid A -> B -> A switches
  within one second) collide and bypass timestamp-only checks.
- Instead, FastAPI signs a compact HMAC-SHA256 session binding token (strictly separate from
  GoTrue's asymmetric JWKS verifier) carrying:
    - `sub`: user UUID
    - `ath`: SHA-256 digest of the exact GoTrue Access JWT (prevents token/binding swapping)
    - `cid`: active_clinic_id bound at issuance (or null)
    - `ver`: active_clinic_session_version bound at issuance
    - `jti`: unique UUIDv7 per issuance
    - `iat_us`: microsecond-precision UTC issuance timestamp (eliminates same-second races)
    - `exp`: expiration epoch matching the paired Access JWT
- Every protected request MUST present BOTH `Authorization: Bearer <jwt>` AND
  `X-Clinic-Session: <binding>`, and FastAPI enforces
  `binding.ver == db.active_clinic_session_version` and (on clinic routes)
  `binding.cid == db.active_clinic_id == route clinic_id`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from app.core.errors import ProblemError
from app.core.uuid7 import generate_uuid7

BINDING_VERSION_PREFIX = "csb1"
BINDING_TYP = "cs_session_binding_v1"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def compute_access_token_hash(raw_access_token: str) -> str:
    digest = hashlib.sha256(raw_access_token.encode("utf-8")).digest()
    return _b64url_encode(digest)


@dataclass(frozen=True, slots=True)
class VerifiedSessionBinding:
    jti: uuid.UUID
    user_id: uuid.UUID
    clinic_id: uuid.UUID | None
    clinic_session_version: int
    issued_at: datetime
    expires_at: datetime


class SessionBindingManager:
    """Issues and verifies HMAC-SHA256 access-token-bound clinic session bindings."""

    def __init__(self, *, secret: str) -> None:
        self._secret_bytes = secret.encode("utf-8")

    def _sign(self, signing_input: bytes) -> str:
        mac = hmac.new(self._secret_bytes, signing_input, hashlib.sha256).digest()
        return _b64url_encode(mac)

    def issue(
        self,
        *,
        user_id: uuid.UUID,
        raw_access_token: str,
        active_clinic_id: uuid.UUID | None,
        active_clinic_session_version: int,
        expires_at: datetime,
        issued_at: datetime | None = None,
    ) -> str:
        now = issued_at or datetime.now(UTC)
        payload = {
            "typ": BINDING_TYP,
            "jti": str(generate_uuid7()),
            "sub": str(user_id),
            "ath": compute_access_token_hash(raw_access_token),
            "cid": str(active_clinic_id) if active_clinic_id is not None else None,
            "ver": int(active_clinic_session_version),
            "iat_us": int(now.timestamp() * 1_000_000),
            "exp": int(expires_at.timestamp()),
        }
        body_b64 = _b64url_encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        signing_input = f"{BINDING_VERSION_PREFIX}.{body_b64}".encode("ascii")
        sig_b64 = self._sign(signing_input)
        return f"{BINDING_VERSION_PREFIX}.{body_b64}.{sig_b64}"

    def verify(
        self,
        binding_token: str | None,
        *,
        expected_user_id: uuid.UUID,
        raw_access_token: str,
    ) -> VerifiedSessionBinding:
        if not binding_token or not binding_token.strip():
            raise ProblemError(
                status_code=401,
                code="MISSING_SESSION_BINDING",
                title="Session binding required",
                detail="Clinic session binding header is required for protected requests.",
            )

        parts = binding_token.strip().split(".")
        if len(parts) != 3 or parts[0] != BINDING_VERSION_PREFIX:
            raise ProblemError(
                status_code=401,
                code="INVALID_SESSION_BINDING",
                title="Invalid session binding",
                detail="Session binding token format is invalid.",
            )

        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        expected_sig = self._sign(signing_input)
        if not hmac.compare_digest(parts[2], expected_sig):
            raise ProblemError(
                status_code=401,
                code="INVALID_SESSION_BINDING",
                title="Invalid session binding",
                detail="Session binding signature verification failed.",
            )

        try:
            data = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
            if data.get("typ") != BINDING_TYP:
                raise ValueError("unexpected typ")
            jti = uuid.UUID(str(data["jti"]))
            sub = uuid.UUID(str(data["sub"]))
            ath = str(data["ath"])
            cid_raw = data.get("cid")
            cid = uuid.UUID(str(cid_raw)) if cid_raw is not None else None
            ver = int(data["ver"])
            iat_us = int(data["iat_us"])
            exp = int(data["exp"])
        except Exception as exc:
            raise ProblemError(
                status_code=401,
                code="INVALID_SESSION_BINDING",
                title="Invalid session binding",
                detail="Session binding token payload is malformed.",
            ) from exc

        if time.time() > exp:
            raise ProblemError(
                status_code=401,
                code="SESSION_BINDING_EXPIRED",
                title="Session expired",
                detail="Session binding has expired. Refresh your session.",
            )

        if sub != expected_user_id:
            raise ProblemError(
                status_code=401,
                code="SESSION_BINDING_MISMATCH",
                title="Session mismatch",
                detail="Session binding subject does not match authenticated user.",
            )

        expected_ath = compute_access_token_hash(raw_access_token)
        if not hmac.compare_digest(ath, expected_ath):
            raise ProblemError(
                status_code=401,
                code="SESSION_BINDING_MISMATCH",
                title="Session mismatch",
                detail="Session binding does not match the presented access token.",
            )

        return VerifiedSessionBinding(
            jti=jti,
            user_id=sub,
            clinic_id=cid,
            clinic_session_version=ver,
            issued_at=datetime.fromtimestamp(iat_us / 1_000_000.0, tz=UTC),
            expires_at=datetime.fromtimestamp(exp, tz=UTC),
        )
