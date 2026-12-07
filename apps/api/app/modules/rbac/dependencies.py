"""FastAPI RBAC permission dependency factory for `/api/v1/clinics/{clinic_id}/*`."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from fastapi import Depends

from app.core.errors import ProblemError
from app.modules.auth.dependencies import TenantPrincipal, require_active_clinic_access
from app.modules.rbac.catalog import PERMISSIONS_BY_CODE


def require_clinic_permission(
    permission_code: str,
) -> Callable[..., Awaitable[TenantPrincipal]]:
    """Enforce a canonical `<domain>:<resource>:<action>` permission strictly inside `clinic_id`."""
    if permission_code not in PERMISSIONS_BY_CODE:
        raise ValueError(
            f"Unknown permission code {permission_code!r};"
            " must exist in CS-VAL-002 74-code catalog."
        )

    async def _dependency(
        tenant: TenantPrincipal = Depends(require_active_clinic_access),
    ) -> TenantPrincipal:
        if permission_code not in tenant.permissions:
            raise ProblemError(
                status_code=403,
                code="INSUFFICIENT_PERMISSION",
                title="Permission denied",
                detail=f"Missing required clinic permission '{permission_code}'.",
            )
        return tenant

    # Tag dependency for automated CI route-to-74-permission parity reflection checks
    _dependency._required_permission = permission_code  # type: ignore[attr-defined]
    return _dependency
