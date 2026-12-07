"""Canonical 5-Role & 74-Permission Registry (CS-VAL-002 single source of truth).

Used identically by:
1. Alembic Migration `0002_phase2_clinics_memberships_rbac` (deterministic seeding of `roles`,
   `permissions`, and `role_permissions`).
2. Process-RAM static RBAC permission resolution (`resolve_permissions_for_roles`).
3. CI route-parity & negative security tests (`test_rbac_catalog.py`).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass

# Fixed deterministic namespace for canonical system catalog UUIDs
_CATALOG_NS = uuid.UUID("7f38c2a0-4e19-4c72-a8b1-9c01e4a52002")


def _catalog_uuid(kind: str, code: str) -> uuid.UUID:
    return uuid.uuid5(_CATALOG_NS, f"clinicsphere:{kind}:{code}")


@dataclass(frozen=True, slots=True)
class RoleSpec:
    id: uuid.UUID
    code: str
    name_en: str
    name_kn: str
    description: str
    requires_mfa: bool
    is_clinical_role: bool


@dataclass(frozen=True, slots=True)
class PermissionSpec:
    id: uuid.UUID
    pid: str
    code: str
    domain: str
    description: str
    is_sensitive_phi: bool
    clinic_roles: tuple[str, ...]


CANONICAL_ROLES: tuple[RoleSpec, ...] = (
    RoleSpec(
        id=_catalog_uuid("role", "clinic_owner"),
        code="clinic_owner",
        name_en="Clinic Owner",
        name_kn="ಕ್ಲಿನಿಕ್ ಮಾಲೀಕರು",
        description="Legal clinic owner managing clinic configuration, staff, billing, and grants.",
        requires_mfa=True,
        is_clinical_role=False,
    ),
    RoleSpec(
        id=_catalog_uuid("role", "clinic_admin"),
        code="clinic_admin",
        name_en="Clinic Admin",
        name_kn="ಕ್ಲಿನಿಕ್ ನಿರ್ವಾಹಕರು",
        description="Operational administrator managing non-owner staff, scheduling, and billing.",
        requires_mfa=True,
        is_clinical_role=False,
    ),
    RoleSpec(
        id=_catalog_uuid("role", "doctor"),
        code="doctor",
        name_en="Doctor",
        name_kn="ವೈದ್ಯರು",
        description="Licensed clinician authoring consultations, diagnoses, and prescriptions.",
        requires_mfa=False,
        is_clinical_role=True,
    ),
    RoleSpec(
        id=_catalog_uuid("role", "nurse"),
        code="nurse",
        name_en="Nurse",
        name_kn="ನರ್ಸ್",
        description="Clinical nursing staff recording triage vitals and reading safe summaries.",
        requires_mfa=False,
        is_clinical_role=True,
    ),
    RoleSpec(
        id=_catalog_uuid("role", "receptionist"),
        code="receptionist",
        name_en="Receptionist",
        name_kn="ಸ್ವಾಗತಕಾರರು",
        description="Front-desk staff handling registration, appointments, queue, and collections.",
        requires_mfa=False,
        is_clinical_role=False,
    ),
)

_ALL_STAFF = ("clinic_owner", "clinic_admin", "doctor", "nurse", "receptionist")
_OWNER_ONLY = ("clinic_owner",)
_OWNER_ADMIN = ("clinic_owner", "clinic_admin")
_OWNER_ADMIN_DOC = ("clinic_owner", "clinic_admin", "doctor")
_OWNER_ADMIN_RECEP = ("clinic_owner", "clinic_admin", "receptionist")
_OWNER_ADMIN_DOC_RECEP = ("clinic_owner", "clinic_admin", "doctor", "receptionist")
_CLINICIANS = ("doctor", "nurse")
_DOCTOR_ONLY = ("doctor",)
_NURSE_ONLY = ("nurse",)
_RECEP_ONLY = ("receptionist",)
_CLINICIANS_RECEP = ("doctor", "nurse", "receptionist")
_NO_CLINIC_ROLE: tuple[str, ...] = ()


def _perm(
    pid: str,
    code: str,
    description: str,
    is_sensitive_phi: bool,
    clinic_roles: tuple[str, ...],
) -> PermissionSpec:
    domain = code.split(":", 1)[0]
    return PermissionSpec(
        id=_catalog_uuid("perm", code),
        pid=pid,
        code=code,
        domain=domain,
        description=description,
        is_sensitive_phi=is_sensitive_phi,
        clinic_roles=clinic_roles,
    )


# Complete canonical 74-permission registry (P-01 through P-74, CS-VAL-002)
CANONICAL_PERMISSIONS: tuple[PermissionSpec, ...] = (
    # Platform Administration (P-01 .. P-13 — Super Admin aal2 ONLY)
    _perm(
        "P-01",
        "platform:clinics:read",
        "Read platform clinic metadata and counts",
        False,
        _NO_CLINIC_ROLE,
    ),
    _perm(
        "P-02",
        "platform:clinics:manage",
        "Approve, suspend, or verify clinics",
        False,
        _NO_CLINIC_ROLE,
    ),
    _perm(
        "P-03",
        "platform:users:manage",
        "Global user suspension and Owner MFA reset",
        False,
        _NO_CLINIC_ROLE,
    ),
    _perm(
        "P-04", "platform:plans:manage", "Manage SaaS subscription plans", False, _NO_CLINIC_ROLE
    ),
    _perm(
        "P-05",
        "platform:subscriptions:manage",
        "Manage clinic subscriptions and limits",
        False,
        _NO_CLINIC_ROLE,
    ),
    _perm(
        "P-06",
        "platform:analytics:read",
        "Read anonymized platform metrics",
        False,
        _NO_CLINIC_ROLE,
    ),
    _perm(
        "P-07",
        "platform:health:read",
        "Read platform queue and backup health",
        False,
        _NO_CLINIC_ROLE,
    ),
    _perm(
        "P-08", "platform:security:read", "Read platform security events", False, _NO_CLINIC_ROLE
    ),
    _perm(
        "P-09",
        "platform:security:manage",
        "Resolve platform security events",
        False,
        _NO_CLINIC_ROLE,
    ),
    _perm(
        "P-10",
        "platform:audit:read",
        "Read platform activity and export logs",
        False,
        _NO_CLINIC_ROLE,
    ),
    _perm(
        "P-11",
        "platform:announcements:manage",
        "Manage platform announcements",
        False,
        _NO_CLINIC_ROLE,
    ),
    _perm(
        "P-12",
        "platform:settings:manage",
        "Manage global platform settings",
        False,
        _NO_CLINIC_ROLE,
    ),
    _perm(
        "P-13",
        "platform:support:break_glass",
        "Activate audited break-glass support access",
        True,
        _NO_CLINIC_ROLE,
    ),
    # Clinic Configuration & Staff (P-14 .. P-29)
    _perm(
        "P-14", "clinic:profile:read", "Read clinic profile, hours, and holidays", False, _ALL_STAFF
    ),
    _perm(
        "P-15",
        "clinic:profile:update",
        "Update clinic legal profile and accept DPA",
        False,
        _OWNER_ONLY,
    ),
    _perm("P-16", "clinic:settings:read", "Read clinic operational settings", False, _ALL_STAFF),
    _perm(
        "P-17", "clinic:settings:update", "Update clinic operational settings", False, _OWNER_ADMIN
    ),
    _perm(
        "P-18",
        "clinic:hours:update",
        "Manage clinic operating hours and holidays",
        False,
        _OWNER_ADMIN,
    ),
    _perm(
        "P-19",
        "clinic:documents:manage",
        "Manage clinic verification compliance proofs",
        False,
        _OWNER_ONLY,
    ),
    _perm(
        "P-20",
        "clinic:subscription:read",
        "View clinic SaaS subscription and quotas",
        False,
        _OWNER_ADMIN,
    ),
    _perm(
        "P-21",
        "clinic:subscription:manage",
        "Request clinic subscription tier changes",
        False,
        _OWNER_ONLY,
    ),
    _perm(
        "P-22",
        "clinic:support_grant:manage",
        "Grant or revoke Super Admin support access",
        False,
        _OWNER_ONLY,
    ),
    _perm(
        "P-23",
        "staff:members:read",
        "List clinic memberships and assigned roles",
        False,
        _ALL_STAFF,
    ),
    _perm(
        "P-24",
        "staff:members:invite",
        "Invite clinic staff and manage invitations",
        False,
        _OWNER_ADMIN,
    ),
    _perm(
        "P-25",
        "staff:members:manage",
        "Manage staff roles and clinic-scoped status",
        False,
        _OWNER_ADMIN,
    ),
    _perm(
        "P-26",
        "doctor:profile:read",
        "Read clinic doctor directory and credentials",
        False,
        _ALL_STAFF,
    ),
    _perm(
        "P-27",
        "doctor:profile:update",
        "Update doctor profile and credentials",
        False,
        _OWNER_ADMIN_DOC,
    ),
    _perm(
        "P-28",
        "doctor:schedule:read",
        "Read doctor schedules, leaves, and overrides",
        False,
        _ALL_STAFF,
    ),
    _perm(
        "P-29",
        "doctor:schedule:update",
        "Update doctor schedules, leaves, and overrides",
        False,
        _OWNER_ADMIN_DOC,
    ),
    # Patient, Appointment & Queue (P-30 .. P-47)
    _perm(
        "P-30",
        "patient:profile:create",
        "Register patient profile and capture consent",
        True,
        _ALL_STAFF,
    ),
    _perm(
        "P-31",
        "patient:profile:read",
        "Search and read patient demographics only",
        True,
        _ALL_STAFF,
    ),
    _perm(
        "P-32",
        "patient:profile:update",
        "Update patient demographics and contacts",
        True,
        _ALL_STAFF,
    ),
    _perm(
        "P-33",
        "patient:profile:merge",
        "Merge duplicate patient profiles within clinic",
        True,
        _OWNER_ADMIN,
    ),
    _perm("P-34", "patient:allergies:read", "Read full patient allergy details", True, _CLINICIANS),
    _perm(
        "P-35",
        "patient:allergies:write",
        "Record or update structured patient allergies",
        True,
        _CLINICIANS,
    ),
    _perm(
        "P-36",
        "patient:history:read",
        "Read patient chronic conditions and history",
        True,
        _CLINICIANS,
    ),
    _perm(
        "P-37",
        "patient:history:write",
        "Record or update chronic conditions and history",
        True,
        _CLINICIANS,
    ),
    _perm("P-38", "patient:consent:read", "Read patient DPDP consent ledger", True, _ALL_STAFF),
    _perm(
        "P-39",
        "patient:consent:manage",
        "Record desk-assisted DPDP consents",
        True,
        _OWNER_ADMIN_RECEP,
    ),
    _perm(
        "P-40",
        "patient:dependents:manage",
        "Manage verified clinic dependent links",
        True,
        _OWNER_ADMIN_RECEP,
    ),
    _perm(
        "P-41",
        "patient:portal_link:manage",
        "Issue or revoke patient portal links",
        True,
        _OWNER_ADMIN_RECEP,
    ),
    _perm(
        "P-42", "appointment:slot:read", "Compute open doctor appointment slots", False, _ALL_STAFF
    ),
    _perm("P-43", "appointment:booking:read", "Read clinic appointment bookings", True, _ALL_STAFF),
    _perm(
        "P-44",
        "appointment:booking:create",
        "Create scheduled booking or walk-in token",
        True,
        _ALL_STAFF,
    ),
    _perm(
        "P-45",
        "appointment:booking:update",
        "Reschedule, cancel, or update booking status",
        True,
        _ALL_STAFF,
    ),
    _perm("P-46", "queue:token:read", "View live OPD waiting-room queue", True, _ALL_STAFF),
    _perm(
        "P-47",
        "queue:token:manage",
        "Manage check-in, triage handover, and queue",
        True,
        _ALL_STAFF,
    ),
    # Clinical, Prescription & Medical Vault (P-48 .. P-60)
    _perm("P-48", "clinical:vitals:read", "Read consultation triage vitals", True, _CLINICIANS),
    _perm(
        "P-49",
        "clinical:vitals:write",
        "Record or update consultation triage vitals",
        True,
        _CLINICIANS,
    ),
    _perm(
        "P-50",
        "clinical:consultation:read",
        "Doctor full consultation read including notes",
        True,
        _DOCTOR_ONLY,
    ),
    _perm(
        "P-51",
        "clinical:consultation:read_summary",
        "Nurse-safe consultation summary read",
        True,
        _NURSE_ONLY,
    ),
    _perm(
        "P-52",
        "clinical:consultation:write",
        "Doctor create or edit draft consultations",
        True,
        _DOCTOR_ONLY,
    ),
    _perm(
        "P-53",
        "clinical:consultation:finalize",
        "Doctor finalize consultation immutably",
        True,
        _DOCTOR_ONLY,
    ),
    _perm(
        "P-54",
        "clinical:addendum:create",
        "Doctor append immutable clinical addenda",
        True,
        _DOCTOR_ONLY,
    ),
    _perm(
        "P-55", "prescription:order:read", "Read clinical prescription orders", True, _CLINICIANS
    ),
    _perm(
        "P-56",
        "prescription:order:write",
        "Doctor author or edit draft prescriptions",
        True,
        _DOCTOR_ONLY,
    ),
    _perm(
        "P-57",
        "prescription:order:print_current",
        "Reception conditional print of today's Rx",
        True,
        _RECEP_ONLY,
    ),
    _perm(
        "P-58", "record:document:upload", "Upload patient medical document", True, _CLINICIANS_RECEP
    ),
    _perm(
        "P-59",
        "record:document:read",
        "Mint audited signed clinical document download",
        True,
        _CLINICIANS,
    ),
    _perm(
        "P-60",
        "record:document:share",
        "Doctor share medical document to patient portal",
        True,
        _DOCTOR_ONLY,
    ),
    # Billing, Reports, Audit, Notifications & Portal (P-61 .. P-74)
    _perm(
        "P-61",
        "billing:invoice:read",
        "Read clinic OPD billing invoices",
        True,
        _OWNER_ADMIN_DOC_RECEP,
    ),
    _perm(
        "P-62",
        "billing:invoice:create",
        "Issue sequential FY OPD invoices",
        True,
        _OWNER_ADMIN_RECEP,
    ),
    _perm(
        "P-63", "billing:invoice:void", "Void OPD invoices (Owner/Admin only)", False, _OWNER_ADMIN
    ),
    _perm(
        "P-64",
        "billing:payment:collect",
        "Capture Cash/UPI/Card OPD payments",
        True,
        _OWNER_ADMIN_RECEP,
    ),
    _perm(
        "P-65",
        "billing:refund:create",
        "Create immutable OPD refunds (Owner/Admin)",
        False,
        _OWNER_ADMIN,
    ),
    _perm(
        "P-66",
        "reports:operations:read",
        "Read operational and workload reports",
        False,
        _OWNER_ADMIN_DOC,
    ),
    _perm(
        "P-67",
        "reports:financial:read",
        "Read clinic-wide revenue and Rule 6F ledger",
        False,
        _OWNER_ADMIN,
    ),
    _perm(
        "P-68",
        "reports:clinical_ops:read",
        "Read aggregate non-PHI clinical ops counts",
        False,
        _OWNER_ADMIN,
    ),
    _perm(
        "P-69", "audit:clinic:read", "Read clinic audit and break-glass logs", True, _OWNER_ADMIN
    ),
    _perm(
        "P-70",
        "audit:export:create",
        "Export audited CSV financial or audit reports",
        True,
        _OWNER_ADMIN,
    ),
    _perm(
        "P-71",
        "notification:dispatch:send",
        "Send approved non-PHI appointment reminder",
        True,
        _OWNER_ADMIN_RECEP,
    ),
    _perm(
        "P-72",
        "notification:templates:manage",
        "Edit clinic bilingual notification templates",
        False,
        _OWNER_ONLY,
    ),
    _perm(
        "P-73",
        "portal:self:access",
        "Authenticated Patient Portal self/dependent access",
        True,
        _NO_CLINIC_ROLE,
    ),
    _perm(
        "P-74",
        "billing:payment:read_own",
        "Read caller's own collected OPD payment totals",
        False,
        _OWNER_ADMIN_RECEP,
    ),
)

ROLES_BY_CODE: dict[str, RoleSpec] = {r.code: r for r in CANONICAL_ROLES}
PERMISSIONS_BY_CODE: dict[str, PermissionSpec] = {p.code: p for p in CANONICAL_PERMISSIONS}

ROLE_PERMISSIONS_MAP: dict[str, frozenset[str]] = {
    role.code: frozenset(p.code for p in CANONICAL_PERMISSIONS if role.code in p.clinic_roles)
    for role in CANONICAL_ROLES
}

MFA_MANDATORY_CLINIC_ROLES: frozenset[str] = frozenset(
    r.code for r in CANONICAL_ROLES if r.requires_mfa
)


def resolve_permissions_for_roles(role_codes: Iterable[str]) -> frozenset[str]:
    """Compute union of canonical permission codes for a user's roles inside ONE clinic."""
    resolved: set[str] = set()
    for code in role_codes:
        resolved.update(ROLE_PERMISSIONS_MAP.get(code, ()))
    return frozenset(resolved)


def roles_require_mfa(role_codes: Iterable[str]) -> bool:
    """Return True if any assigned role within the active clinic mandates AAL2 MFA."""
    return any(code in MFA_MANDATORY_CLINIC_ROLES for code in role_codes)
