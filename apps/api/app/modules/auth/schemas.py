"""Pydantic v2 request and response contracts for Phase 1 Auth & Identity endpoints.

Security invariant (ADR-08):
- `refresh_token` is NEVER accepted from JSON bodies and NEVER serialized into JSON responses;
  it travels exclusively via an `HttpOnly; SameSite=Strict` cookie scoped to `/api/v1/auth`.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


def _validate_strong_password(value: str) -> str:
    if len(value) < 12:
        raise ValueError("Password must be at least 12 characters long.")
    if value.strip() != value or not value.strip():
        raise ValueError("Password must not start or end with whitespace.")
    return value


class StrictRequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)


class LoginRequest(StrictRequestModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class ForgotPasswordRequest(StrictRequestModel):
    """Client cannot supply redirect_to; server injects settings.password_reset_redirect_url."""

    email: EmailStr


class ResetPasswordRequest(StrictRequestModel):
    token_hash: str = Field(min_length=8, max_length=512)
    new_password: str = Field(min_length=12, max_length=256)

    @field_validator("new_password")
    @classmethod
    def check_password_strength(cls, v: str) -> str:
        return _validate_strong_password(v)


class ChangePasswordRequest(StrictRequestModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)

    @field_validator("new_password")
    @classmethod
    def check_password_strength(cls, v: str) -> str:
        return _validate_strong_password(v)


class MfaEnrollRequest(StrictRequestModel):
    friendly_name: str = Field(default="ClinicSphere Authenticator", min_length=1, max_length=80)


class MfaChallengeRequest(StrictRequestModel):
    factor_id: str = Field(min_length=1, max_length=128)


class MfaVerifyRequest(StrictRequestModel):
    factor_id: str = Field(min_length=1, max_length=128)
    challenge_id: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=8, pattern=r"^\d{6,8}$")


class SwitchActiveClinicRequest(StrictRequestModel):
    """Owner-modified ADR-03: switches single active clinic across all devices and browsers."""

    clinic_id: uuid.UUID


class UpdateProfileRequest(StrictRequestModel):
    full_name: str | None = Field(default=None, min_length=1, max_length=150)
    preferred_locale: Literal["en", "kn"] | None = None
    timezone: str | None = Field(default=None, min_length=1, max_length=50)


# --- Responses (zero refresh_token exposure) ---


class UserProfileResponse(BaseModel):
    full_name: str
    preferred_locale: Literal["en", "kn"]
    timezone: str
    avatar_storage_path: str | None = None


class ActiveClinicContextResponse(BaseModel):
    active_clinic_id: uuid.UUID | None
    active_clinic_session_version: int
    active_clinic_switched_at: datetime | None


class UserClinicMembershipResponse(BaseModel):
    membership_id: uuid.UUID
    clinic_id: uuid.UUID
    clinic_slug: str
    clinic_code: str
    clinic_name: str
    clinic_status: str
    membership_status: str
    auth_version: int
    roles: list[str]
    permissions: list[str]


class AuthMeResponse(BaseModel):
    user_id: uuid.UUID
    email: str
    status: str
    is_platform_admin: bool
    aal: Literal["aal1", "aal2"]
    mfa_enforced_by_role: bool
    mfa_required: bool
    idle_timeout_minutes: int
    profile: UserProfileResponse
    clinic_context: ActiveClinicContextResponse
    memberships: list[UserClinicMembershipResponse] = Field(default_factory=list)


class AuthTokenResponse(BaseModel):
    """Returned to browser RAM ONLY (never includes refresh_token)."""

    access_token: str
    session_binding_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in: int
    aal: Literal["aal1", "aal2"]
    mfa_required: bool
    active_clinic_id: uuid.UUID | None
    active_clinic_session_version: int


class ActiveClinicSwitchResponse(BaseModel):
    access_token: str
    session_binding_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in: int
    aal: Literal["aal1", "aal2"]
    active_clinic_id: uuid.UUID
    active_clinic_session_version: int
    active_clinic_switched_at: datetime | None
    switched: bool = True
    other_sessions_revoked: bool = True


class MfaFactorResponse(BaseModel):
    id: str
    factor_type: str
    status: str
    friendly_name: str | None = None


class MfaStatusResponse(BaseModel):
    aal: Literal["aal1", "aal2"]
    mfa_enforced_by_role: bool
    mfa_required: bool
    factors: list[MfaFactorResponse]


class MfaEnrollResponse(BaseModel):
    factor_id: str
    factor_type: str
    qr_code: str
    secret: str
    uri: str


class MfaChallengeResponse(BaseModel):
    challenge_id: str
    expires_at: int


class MessageResponse(BaseModel):
    status: str
    message: str


class ClinicSessionCheckResponse(BaseModel):
    clinic_id: uuid.UUID
    user_id: uuid.UUID
    aal: Literal["aal1", "aal2"]
    active_clinic_session_version: int
    membership_auth_version: int
    roles: list[str]
    status: str = "active_clinic_verified"
