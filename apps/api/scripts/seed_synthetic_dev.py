"""Synthetic-only Phase 1 + Phase 2 development seed script (ZERO real patient or user PII!).

Creates three synthetic local test accounts, two synthetic active clinics (`clinic-alpha`,
`clinic-beta`), and synthetic clinic memberships + canonical role assignments.
"""

from __future__ import annotations

import asyncio
import uuid

from sqlalchemy import select

from app.core.db.session import get_session_factory
from app.core.db.tenant_context import TenantContext, bind_tenant_context
from app.core.uuid7 import generate_uuid7
from app.modules.auth.models import User, UserProfile, UserSecuritySettings
from app.modules.rbac.catalog import ROLES_BY_CODE
from app.modules.rbac.models import MembershipRole
from app.modules.tenants.models import Clinic, ClinicMembership

SYNTHETIC_USERS = [
    {
        "id": uuid.UUID("01900000-0000-7000-8000-000000000001"),
        "email": "superadmin.synthetic@clinicsphere.example.com",
        "full_name": "Synthetic Platform Admin",
        "locale": "en",
        "is_platform_admin": True,
        "mfa_enforced": True,
    },
    {
        "id": uuid.UUID("01900000-0000-7000-8000-000000000002"),
        "email": "owner.synthetic@clinicsphere.example.com",
        "full_name": "Dr. Synthetic Owner",
        "locale": "kn",
        "is_platform_admin": False,
        "mfa_enforced": True,
    },
    {
        "id": uuid.UUID("01900000-0000-7000-8000-000000000003"),
        "email": "staff.synthetic@clinicsphere.example.com",
        "full_name": "Synthetic Front Desk",
        "locale": "en",
        "is_platform_admin": False,
        "mfa_enforced": False,
    },
]

SYNTHETIC_CLINICS = [
    {
        "id": uuid.UUID("01900000-0000-7000-8000-000000000101"),
        "slug": "clinic-alpha",
        "clinic_code": "CSALPHA",
        "name": "Synthetic Alpha Clinic",
        "phone": "+919000000101",
        "email": "alpha@clinicsphere.example.com",
        "address_line1": "100 Synthetic Main Road",
        "city": "Bengaluru",
        "pincode": "560001",
    },
    {
        "id": uuid.UUID("01900000-0000-7000-8000-000000000102"),
        "slug": "clinic-beta",
        "clinic_code": "CSBETA",
        "name": "Synthetic Beta Clinic",
        "phone": "+919000000102",
        "email": "beta@clinicsphere.example.com",
        "address_line1": "200 Synthetic Cross",
        "city": "Mysuru",
        "pincode": "570001",
    },
]


async def seed() -> None:
    factory = get_session_factory()
    admin_id = SYNTHETIC_USERS[0]["id"]
    owner_id = SYNTHETIC_USERS[1]["id"]
    staff_id = SYNTHETIC_USERS[2]["id"]
    clinic_a = SYNTHETIC_CLINICS[0]["id"]
    clinic_b = SYNTHETIC_CLINICS[1]["id"]

    async with factory() as session:
        async with session.begin():
            await bind_tenant_context(
                session,
                TenantContext(
                    contour="platform_admin",
                    user_id=admin_id,
                    request_id="seed-synthetic-dev",
                ),
            )
            for item in SYNTHETIC_USERS:
                if await session.scalar(select(User).where(User.id == item["id"])) is None:
                    session.add(
                        User(
                            id=item["id"],
                            email=item["email"],
                            status="active",
                            is_platform_admin=item["is_platform_admin"],
                        )
                    )
                    session.add(
                        UserProfile(
                            user_id=item["id"],
                            full_name=item["full_name"],
                            preferred_locale=item["locale"],
                        )
                    )
                    session.add(
                        UserSecuritySettings(
                            user_id=item["id"],
                            mfa_enforced_by_role=item["mfa_enforced"],
                        )
                    )
            for cl in SYNTHETIC_CLINICS:
                if await session.scalar(select(Clinic).where(Clinic.id == cl["id"])) is None:
                    session.add(
                        Clinic(
                            id=cl["id"],
                            slug=cl["slug"],
                            clinic_code=cl["clinic_code"],
                            name=cl["name"],
                            phone=cl["phone"],
                            email=cl["email"],
                            address_line1=cl["address_line1"],
                            city=cl["city"],
                            pincode=cl["pincode"],
                            status="active",
                            approved_by_user_id=admin_id,
                        )
                    )

        # Seed memberships & roles under tenant_staff contour for each clinic
        assignments = [
            (clinic_a, owner_id, ("clinic_owner", "doctor")),
            (clinic_a, staff_id, ("receptionist",)),
            (clinic_b, owner_id, ("clinic_owner", "doctor")),
        ]
        for cid, uid, role_codes in assignments:
            async with session.begin():
                await bind_tenant_context(
                    session,
                    TenantContext(
                        contour="tenant_staff",
                        user_id=owner_id,
                        clinic_id=cid,
                        roles=("clinic_owner",),
                        request_id="seed-synthetic-dev",
                    ),
                )
                existing_mem = await session.scalar(
                    select(ClinicMembership).where(
                        ClinicMembership.clinic_id == cid,
                        ClinicMembership.user_id == uid,
                    )
                )
                if existing_mem is None:
                    mem_id = generate_uuid7()
                    session.add(
                        ClinicMembership(
                            id=mem_id,
                            clinic_id=cid,
                            user_id=uid,
                            status="active",
                        )
                    )
                    await session.flush()
                    for code in role_codes:
                        session.add(
                            MembershipRole(
                                id=generate_uuid7(),
                                clinic_id=cid,
                                membership_id=mem_id,
                                role_id=ROLES_BY_CODE[code].id,
                                assigned_by_user_id=owner_id,
                            )
                        )
    print("Seeded 3 synthetic dev accounts + 2 synthetic clinics with memberships & roles.")


if __name__ == "__main__":
    asyncio.run(seed())
