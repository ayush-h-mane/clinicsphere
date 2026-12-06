"""Centralized transaction-scoped PostgreSQL RLS GUC binder (Finding H & CS-OPT-003).

ONLY this audited module calls PostgreSQL `set_config(..., ..., true)` (`SET LOCAL`).
All transaction-local session variables are bound in ONE batched SQL round trip and
automatically wiped by PostgreSQL on COMMIT or ROLLBACK (Supavisor-safe).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Literal

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

RequestContour = Literal[
    "auth_discovery",
    "tenant_staff",
    "patient_portal",
    "platform_admin",
    "break_glass",
    "background_worker",
]

_BATCHED_SET_CONFIG_SQL = text(
    """
    SELECT
        set_config('app.request_contour', :contour, true),
        set_config('app.current_user_id', :user_id, true),
        set_config('app.current_clinic_id', :clinic_id, true),
        set_config('app.current_roles', :roles, true),
        set_config('app.request_id', :request_id, true),
        set_config('app.active_grant_id', :active_grant_id, true)
    """
)


@dataclass(frozen=True, slots=True)
class TenantContext:
    contour: RequestContour
    user_id: uuid.UUID | None = None
    clinic_id: uuid.UUID | None = None
    roles: tuple[str, ...] = ()
    request_id: str = ""
    active_grant_id: uuid.UUID | None = None


async def bind_tenant_context(session: AsyncSession, ctx: TenantContext) -> None:
    """Bind all transaction-local RLS GUCs in a single SQL round trip.

    Must execute inside an active `async with session.begin():` transaction.
    Empty string values evaluate fail-closed via `NULLIF(current_setting(...), '')::uuid`.
    """
    await session.execute(
        _BATCHED_SET_CONFIG_SQL,
        {
            "contour": ctx.contour,
            "user_id": str(ctx.user_id) if ctx.user_id else "",
            "clinic_id": str(ctx.clinic_id) if ctx.clinic_id else "",
            "roles": ",".join(ctx.roles),
            "request_id": ctx.request_id,
            "active_grant_id": str(ctx.active_grant_id) if ctx.active_grant_id else "",
        },
    )
