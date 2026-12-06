"""Synthetic-only Phase 1 development seed script (ZERO real patient or user PII!).

Creates three synthetic local test accounts in Domain A (`users`, `user_profiles`,
`user_security_settings`) under explicit `platform_admin` context.
"""

from __future__ import annotations

import asyncio
import uuid

from sqlalchemy import select

from app.core.db.session import get_session_factory
from app.core.db.tenant_context import TenantContext, bind_tenant_context
from app.modules.auth.models import User, UserProfile, UserSecuritySettings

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


async def seed() -> None:
    factory = get_session_factory()
    async with factory() as session:
        async with session.begin():
            await bind_tenant_context(
                session,
                TenantContext(
                    contour="platform_admin",
                    user_id=SYNTHETIC_USERS[0]["id"],
                    request_id="seed-synthetic-dev",
                ),
            )
            for item in SYNTHETIC_USERS:
                existing = await session.scalar(select(User).where(User.id == item["id"]))
                if existing is not None:
                    continue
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
    print("Seeded 3 synthetic Phase 1 dev accounts (zero real PII).")


if __name__ == "__main__":
    asyncio.run(seed())
