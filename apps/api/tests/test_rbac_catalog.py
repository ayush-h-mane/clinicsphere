"""Canonical 74-Permission RBAC Catalog & FastAPI Route-Parity Reflection Tests (CS-VAL-002)."""

from __future__ import annotations

import re

import pytest
from fastapi.routing import APIRoute

from app.core.config import Settings
from app.core.ratelimit.sqlite_wal import SQLiteWALRateLimiter
from app.core.security.jwks import JWKSJwtVerifier
from app.core.security.session_binding import SessionBindingManager
from app.main import create_app
from app.modules.rbac.catalog import (
    CANONICAL_PERMISSIONS,
    CANONICAL_ROLES,
    MFA_MANDATORY_CLINIC_ROLES,
    PERMISSIONS_BY_CODE,
    ROLE_PERMISSIONS_MAP,
    resolve_permissions_for_roles,
)
from app.modules.rbac.dependencies import require_clinic_permission
from tests.conftest import FakeSupabaseAuthClient, InMemoryAuthRepository, RSATestKeyPair


def test_canonical_74_permissions_and_5_roles_integrity() -> None:
    assert len(CANONICAL_ROLES) == 5
    assert {r.code for r in CANONICAL_ROLES} == {
        "clinic_owner",
        "clinic_admin",
        "doctor",
        "nurse",
        "receptionist",
    }
    assert MFA_MANDATORY_CLINIC_ROLES == frozenset({"clinic_owner", "clinic_admin"})

    assert len(CANONICAL_PERMISSIONS) == 74
    assert len({p.code for p in CANONICAL_PERMISSIONS}) == 74
    assert len({p.id for p in CANONICAL_PERMISSIONS}) == 74
    assert {p.pid for p in CANONICAL_PERMISSIONS} == {f"P-{i:02d}" for i in range(1, 75)}

    code_re = re.compile(r"^[a-z_]+:[a-z_]+:[a-z_]+$")
    for perm in CANONICAL_PERMISSIONS:
        assert code_re.match(perm.code), f"Non-canonical permission code: {perm.code}"


def test_key_clinical_and_financial_rbac_boundaries() -> None:
    owner_perms = ROLE_PERMISSIONS_MAP["clinic_owner"]
    doctor_perms = ROLE_PERMISSIONS_MAP["doctor"]
    nurse_perms = ROLE_PERMISSIONS_MAP["nurse"]
    recep_perms = ROLE_PERMISSIONS_MAP["receptionist"]

    # Non-clinical Clinic Owner MUST hold ZERO clinical PHI permissions
    for clinical_perm in (
        "patient:allergies:read",
        "patient:history:read",
        "clinical:vitals:read",
        "clinical:consultation:read",
        "clinical:consultation:write",
        "prescription:order:write",
        "record:document:read",
    ):
        assert clinical_perm not in owner_perms

    # Dual-role Owner + Doctor receives union strictly within that clinic
    dual_perms = resolve_permissions_for_roles(("clinic_owner", "doctor"))
    assert "clinic:profile:update" in dual_perms
    assert "clinical:consultation:read" in dual_perms
    assert "clinical:consultation:write" in doctor_perms

    # Nurse gets summary view ONLY (never full Doctor consultation read)
    assert "clinical:consultation:read_summary" in nurse_perms
    assert "clinical:consultation:read" not in nurse_perms

    # Receptionist gets dedicated P-74 own-collection read, NEVER clinic-wide finance/void/refund
    assert "billing:payment:read_own" in recep_perms
    assert "billing:invoice:read" in recep_perms
    assert "reports:financial:read" not in recep_perms
    assert "billing:invoice:void" not in recep_perms
    assert "billing:refund:create" not in recep_perms
    assert "patient:history:read" not in recep_perms


def test_require_clinic_permission_rejects_unknown_shorthand() -> None:
    with pytest.raises(ValueError, match="Unknown permission code"):
        require_clinic_permission("clinic:manage_all")


def _iter_api_routes(routes):
    for route in routes:
        if isinstance(route, APIRoute):
            yield route
        nested = getattr(route, "routes", None)
        if nested:
            yield from _iter_api_routes(nested)
        orig = getattr(route, "original_router", None)
        if orig is not None and getattr(orig, "routes", None):
            yield from _iter_api_routes(orig.routes)


def test_ci_route_parity_all_clinic_rbac_routes_map_to_canonical_permissions(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    app = create_app(
        settings=test_settings,
        rate_limiter=rate_limiter,
        jwt_verifier=jwt_verifier,
        session_binding_manager=session_binding_manager,
        auth_client=FakeSupabaseAuthClient(keypair=rsa_keypair),
        auth_repository=InMemoryAuthRepository(),
        enable_maintenance_loop=False,
    )

    checked_routes = 0
    for route in _iter_api_routes(app.routes):
        if not route.path.startswith("/api/v1/clinics/{clinic_id}/"):
            continue
        if route.path == "/api/v1/clinics/{clinic_id}/session-check":
            continue

        found_perms = [
            getattr(dep.call, "_required_permission", None)
            for dep in route.dependant.dependencies
            if getattr(dep.call, "_required_permission", None) is not None
        ]
        assert len(found_perms) == 1, f"Route {route.methods} {route.path} missing canonical RBAC!"
        assert found_perms[0] in PERMISSIONS_BY_CODE
        checked_routes += 1

    assert checked_routes >= 3
