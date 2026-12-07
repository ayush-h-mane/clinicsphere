"""Pydantic v2 request and response DTOs for Phase 2 Clinic & Membership Foundation."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.modules.rbac.catalog import ROLES_BY_CODE


class ClinicProfileResponse(BaseModel):
    id: uuid.UUID
    slug: str
    clinic_code: str
    name: str
    legal_name: str | None = None
    city: str
    state: str
    timezone: str
    default_locale: Literal["en", "kn"]
    status: str
    dpa_accepted_at: datetime | None = None
    dpa_version: str | None = None


class ClinicMemberResponse(BaseModel):
    membership_id: uuid.UUID
    clinic_id: uuid.UUID
    user_id: uuid.UUID
    email: str
    full_name: str
    status: Literal["active", "suspended", "revoked"]
    auth_version: int
    access_revoked_at: datetime | None = None
    joined_at: datetime
    suspended_at: datetime | None = None
    suspension_reason: str | None = None
    roles: list[str]


class ClinicMembersListResponse(BaseModel):
    clinic_id: uuid.UUID
    items: list[ClinicMemberResponse]


class UpdateClinicMemberRequest(BaseModel):
    """Clinic-scoped membership status & role update (`PATCH /clinics/{cid}/members/{mid}`)."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    status: Literal["active", "suspended", "revoked"] | None = None
    role_codes: list[str] | None = Field(default=None, min_length=1, max_length=5)
    suspension_reason: str | None = Field(default=None, max_length=500)

    @field_validator("role_codes")
    @classmethod
    def validate_canonical_roles(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        deduped = sorted(set(v))
        unknown = [code for code in deduped if code not in ROLES_BY_CODE]
        if unknown:
            raise ValueError(f"Unknown clinic role code(s): {', '.join(unknown)}")
        return deduped

    @model_validator(mode="after")
    def require_at_least_one_mutation(self) -> UpdateClinicMemberRequest:
        if self.status is None and self.role_codes is None:
            raise ValueError("Provide at least one of 'status' or 'role_codes'.")
        return self
