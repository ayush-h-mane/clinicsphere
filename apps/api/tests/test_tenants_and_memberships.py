"""Phase 2 Clinic, Membership, Role Assignment, RBAC & NEG-05 + ADR-03 Tests."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.ratelimit.sqlite_wal import SQLiteWALRateLimiter
from app.core.security.jwks import JWKSJwtVerifier
from app.core.security.session_binding import SessionBindingManager
from app.core.uuid7 import generate_uuid7
from app.main import create_app
from tests.conftest import (
    FakeSupabaseAuthClient,
    InMemoryAuthRepository,
    InMemoryTenantRepository,
    RSATestKeyPair,
    SyntheticClinic,
    make_synthetic_user_state,
)

ALLOWED_ORIGIN = "http://localhost:5173"
TEST_PASSWORD = "SyntheticStrongPassword!2026"  # noqa: S105


async def _db_ok() -> bool:
    return True


def _headers(
    access_token: str, binding_token: str, *, with_origin: bool = False
) -> dict[str, str]:
    h = {
        "Authorization": f"Bearer {access_token}",
        "X-Clinic-Session": binding_token,
    }
    if with_origin:
        h["Origin"] = ALLOWED_ORIGIN
    return h


def _build_phase2_harness(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
):
    auth_client = FakeSupabaseAuthClient(keypair=rsa_keypair)
    auth_repo = InMemoryAuthRepository()
    tenant_repo = InMemoryTenantRepository(auth_repo)
    app = create_app(
        settings=test_settings,
        rate_limiter=rate_limiter,
        jwt_verifier=jwt_verifier,
        session_binding_manager=session_binding_manager,
        auth_client=auth_client,
        auth_repository=auth_repo,
        tenant_repository=tenant_repo,
        db_readiness_check=_db_ok,
        enable_maintenance_loop=False,
    )
    return app, auth_client, auth_repo, tenant_repo


def _login_aal1(client: TestClient, email: str) -> tuple[str, str]:
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": TEST_PASSWORD})
    assert resp.status_code == 200
    body = resp.json()
    return body["access_token"], body["session_binding_token"]


def _login_aal2(client: TestClient, email: str, factor_id: str) -> tuple[str, str]:
    t1, b1 = _login_aal1(client, email)
    ch = client.post(
        "/api/v1/auth/mfa/challenge",
        json={"factor_id": factor_id},
        headers=_headers(t1, b1),
    )
    assert ch.status_code == 200
    ver = client.post(
        "/api/v1/auth/mfa/verify",
        json={"factor_id": factor_id, "challenge_id": ch.json()["challenge_id"], "code": "123456"},
        headers=_headers(t1, b1),
    )
    assert ver.status_code == 200
    return ver.json()["access_token"], ver.json()["session_binding_token"]


def test_auth_me_returns_memberships_and_clinic_profile_and_roster_work(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    app, auth_client, auth_repo, _ = _build_phase2_harness(
        test_settings, rsa_keypair, jwt_verifier, session_binding_manager, rate_limiter
    )
    clinic_a = generate_uuid7()
    clinic_b = generate_uuid7()
    auth_repo.seed_clinic(
        SyntheticClinic(
            id=clinic_a, slug="alpha-clinic", clinic_code="ALPHA01", name="Alpha Clinic"
        )
    )
    auth_repo.seed_clinic(
        SyntheticClinic(id=clinic_b, slug="beta-clinic", clinic_code="BETA01", name="Beta Clinic")
    )

    owner_id = generate_uuid7()
    recep_id = generate_uuid7()
    outsider_id = generate_uuid7()

    auth_client.register_user(
        user_id=owner_id,
        email="owner@synthetic.example.com",
        password=TEST_PASSWORD,
        verified_factor_id="fac_own",
    )
    auth_client.register_user(
        user_id=recep_id, email="recep@synthetic.example.com", password=TEST_PASSWORD
    )
    auth_client.register_user(
        user_id=outsider_id, email="outsider@synthetic.example.com", password=TEST_PASSWORD
    )

    auth_repo.seed_user(
        make_synthetic_user_state(
            user_id=owner_id,
            email="owner@synthetic.example.com",
            full_name="Dr. Alpha Owner",
            mfa_enforced_by_role=False,  # Role itself mandates MFA!
            active_clinic_id=clinic_a,
        )
    )
    auth_repo.seed_membership(
        clinic_id=clinic_a, user_id=owner_id, roles=("clinic_owner", "doctor")
    )
    auth_repo.seed_user(
        make_synthetic_user_state(
            user_id=recep_id,
            email="recep@synthetic.example.com",
            full_name="Front Desk One",
            mfa_enforced_by_role=False,
            active_clinic_id=clinic_a,
        )
    )
    recep_mem = auth_repo.seed_membership(
        clinic_id=clinic_a, user_id=recep_id, roles=("receptionist",)
    )
    auth_repo.seed_user(
        make_synthetic_user_state(
            user_id=outsider_id,
            email="outsider@synthetic.example.com",
            full_name="Beta Only User",
            mfa_enforced_by_role=False,
            active_clinic_id=clinic_b,
        )
    )
    auth_repo.seed_membership(clinic_id=clinic_b, user_id=outsider_id, roles=("doctor",))

    # 1) Role-mandated MFA (NEG-17): Owner with mfa_enforced_by_role=False STILL blocked at AAL1!
    owner_client = TestClient(app)
    own_t1, own_b1 = _login_aal1(owner_client, "owner@synthetic.example.com")
    r_aal1 = owner_client.get(
        f"/api/v1/clinics/{clinic_a}/profile", headers=_headers(own_t1, own_b1)
    )
    assert r_aal1.status_code == 403
    assert r_aal1.json()["code"] == "MFA_REQUIRED"

    # Elevate Owner to AAL2 -> /auth/me shows memberships + /profile & /members succeed
    own_t2, own_b2 = _login_aal2(owner_client, "owner@synthetic.example.com", "fac_own")
    me = owner_client.get("/api/v1/auth/me", headers=_headers(own_t2, own_b2))
    assert me.status_code == 200
    assert len(me.json()["memberships"]) == 1
    assert me.json()["memberships"][0]["clinic_slug"] == "alpha-clinic"
    assert sorted(me.json()["memberships"][0]["roles"]) == ["clinic_owner", "doctor"]

    prof = owner_client.get(f"/api/v1/clinics/{clinic_a}/profile", headers=_headers(own_t2, own_b2))
    assert prof.status_code == 200
    assert prof.json()["clinic_code"] == "ALPHA01"

    roster = owner_client.get(
        f"/api/v1/clinics/{clinic_a}/members", headers=_headers(own_t2, own_b2)
    )
    assert roster.status_code == 200
    assert len(roster.json()["items"]) == 2
    # Outsider from Clinic B MUST NOT appear in Clinic A roster
    assert all(m["user_id"] != str(outsider_id) for m in roster.json()["items"])

    # 2) Receptionist allowed GET /profile & GET /members, DENIED (403) on PATCH /members
    recep_client = TestClient(app)
    rt, rb = _login_aal1(recep_client, "recep@synthetic.example.com")
    assert (
        recep_client.get(
            f"/api/v1/clinics/{clinic_a}/members", headers=_headers(rt, rb)
        ).status_code
        == 200
    )
    r_denied = recep_client.patch(
        f"/api/v1/clinics/{clinic_a}/members/{recep_mem.id}",
        json={"role_codes": ["clinic_owner"]},
        headers=_headers(rt, rb),
    )
    assert r_denied.status_code == 403
    assert r_denied.json()["code"] == "INSUFFICIENT_PERMISSION"


def test_owner_protection_last_owner_guard_and_cross_clinic_isolation(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    app, auth_client, auth_repo, _ = _build_phase2_harness(
        test_settings, rsa_keypair, jwt_verifier, session_binding_manager, rate_limiter
    )
    clinic_a = generate_uuid7()
    clinic_b = generate_uuid7()

    owner_id = generate_uuid7()
    admin_id = generate_uuid7()
    nurse_id = generate_uuid7()
    b_staff_id = generate_uuid7()

    for uid, em, fid in (
        (owner_id, "owner.p@synthetic.example.com", "fac_o"),
        (admin_id, "admin.p@synthetic.example.com", "fac_a"),
        (nurse_id, "nurse.p@synthetic.example.com", None),
        (b_staff_id, "bstaff.p@synthetic.example.com", None),
    ):
        auth_client.register_user(
            user_id=uid, email=em, password=TEST_PASSWORD, verified_factor_id=fid
        )
        auth_repo.seed_user(
            make_synthetic_user_state(
                user_id=uid,
                email=em,
                mfa_enforced_by_role=fid is not None,
                active_clinic_id=clinic_b if uid == b_staff_id else clinic_a,
            )
        )

    owner_mem = auth_repo.seed_membership(
        clinic_id=clinic_a, user_id=owner_id, roles=("clinic_owner",)
    )
    auth_repo.seed_membership(clinic_id=clinic_a, user_id=admin_id, roles=("clinic_admin",))
    nurse_mem = auth_repo.seed_membership(clinic_id=clinic_a, user_id=nurse_id, roles=("nurse",))
    b_mem = auth_repo.seed_membership(clinic_id=clinic_b, user_id=b_staff_id, roles=("doctor",))

    admin_client = TestClient(app)
    at, ab = _login_aal2(admin_client, "admin.p@synthetic.example.com", "fac_a")

    # Clinic Admin CANNOT suspend Owner or grant clinic_owner (403 OWNER_ROLE_PROTECTED)
    r_adm_owner = admin_client.patch(
        f"/api/v1/clinics/{clinic_a}/members/{owner_mem.id}",
        json={"status": "suspended"},
        headers=_headers(at, ab),
    )
    assert r_adm_owner.status_code == 403
    assert r_adm_owner.json()["code"] == "OWNER_ROLE_PROTECTED"

    r_adm_grant_owner = admin_client.patch(
        f"/api/v1/clinics/{clinic_a}/members/{nurse_mem.id}",
        json={"role_codes": ["clinic_owner"]},
        headers=_headers(at, ab),
    )
    assert r_adm_grant_owner.status_code == 403
    assert r_adm_grant_owner.json()["code"] == "OWNER_ROLE_PROTECTED"

    # Clinic Owner CANNOT suspend or demote the LAST active clinic_owner (409)
    owner_client = TestClient(app)
    ot, ob = _login_aal2(owner_client, "owner.p@synthetic.example.com", "fac_o")
    r_last = owner_client.patch(
        f"/api/v1/clinics/{clinic_a}/members/{owner_mem.id}",
        json={"status": "suspended"},
        headers=_headers(ot, ob),
    )
    assert r_last.status_code == 409
    assert r_last.json()["code"] == "LAST_CLINIC_OWNER_PROTECTED"

    # Cross-clinic membership_id MUST return 404 MEMBER_NOT_FOUND
    r_cross = owner_client.patch(
        f"/api/v1/clinics/{clinic_a}/members/{b_mem.id}",
        json={"status": "suspended"},
        headers=_headers(ot, ob),
    )
    assert r_cross.status_code == 404
    assert r_cross.json()["code"] == "MEMBER_NOT_FOUND"


def test_neg05_and_adr03_single_clinic_suspension_allows_switch_to_clinic_b_and_no_role_bleed(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    """Proves NEG-05 + Owner-modified ADR-03 + dual-clinic role non-bleed end-to-end:
    - Multi-clinic user holds `doctor` at Clinic A and `receptionist` at Clinic B (active on A).
    - Clinic A Owner suspends user at Clinic A -> auth_version bumps, sessions_revoked_before
      remains NULL, Clinic A access fails immediately (403 CLINIC_MEMBERSHIP_REQUIRED).
    - User reads /auth/me (sees A suspended, B active), switches active clinic to Clinic B (200),
      accesses Clinic B profile (200), and is still strictly limited to `receptionist` permissions
      on Clinic B (zero role bleed!)."""
    app, auth_client, auth_repo, _ = _build_phase2_harness(
        test_settings, rsa_keypair, jwt_verifier, session_binding_manager, rate_limiter
    )
    clinic_a = generate_uuid7()
    clinic_b = generate_uuid7()
    owner_a_id = generate_uuid7()
    multi_id = generate_uuid7()

    auth_client.register_user(
        user_id=owner_a_id,
        email="ownera@synthetic.example.com",
        password=TEST_PASSWORD,
        verified_factor_id="fac_oa",
    )
    auth_client.register_user(
        user_id=multi_id,
        email="multi@synthetic.example.com",
        password=TEST_PASSWORD,
    )
    auth_repo.seed_user(
        make_synthetic_user_state(
            user_id=owner_a_id,
            email="ownera@synthetic.example.com",
            mfa_enforced_by_role=True,
            active_clinic_id=clinic_a,
        )
    )
    auth_repo.seed_membership(clinic_id=clinic_a, user_id=owner_a_id, roles=("clinic_owner",))

    auth_repo.seed_user(
        make_synthetic_user_state(
            user_id=multi_id,
            email="multi@synthetic.example.com",
            mfa_enforced_by_role=False,
            active_clinic_id=clinic_a,
        )
    )
    multi_mem_a = auth_repo.seed_membership(
        clinic_id=clinic_a, user_id=multi_id, roles=("doctor",)
    )
    multi_mem_b = auth_repo.seed_membership(
        clinic_id=clinic_b, user_id=multi_id, roles=("receptionist",)
    )

    owner_client = TestClient(app)
    multi_client = TestClient(app)
    ot, ob = _login_aal2(owner_client, "ownera@synthetic.example.com", "fac_oa")
    mt, mb = _login_aal1(multi_client, "multi@synthetic.example.com")

    # Multi-clinic user works in Clinic A before suspension
    assert (
        multi_client.get(
            f"/api/v1/clinics/{clinic_a}/profile", headers=_headers(mt, mb)
        ).status_code
        == 200
    )

    # Clinic A Owner suspends multi-clinic user at Clinic A ONLY
    r_susp = owner_client.patch(
        f"/api/v1/clinics/{clinic_a}/members/{multi_mem_a.id}",
        json={"status": "suspended", "suspension_reason": "Contract ended at Clinic A"},
        headers=_headers(ot, ob),
    )
    assert r_susp.status_code == 200
    assert r_susp.json()["status"] == "suspended"
    assert r_susp.json()["auth_version"] == 2
    assert r_susp.json()["access_revoked_at"] is not None
    # NEG-05 invariant: global sessions_revoked_before is NEVER touched!
    assert auth_repo.users[multi_id].sessions_revoked_before is None

    # 1) Next request to Clinic A fails IMMEDIATELY (0-second clinic-scoped revocation!)
    r_a_blocked = multi_client.get(
        f"/api/v1/clinics/{clinic_a}/profile", headers=_headers(mt, mb)
    )
    assert r_a_blocked.status_code == 403
    assert r_a_blocked.json()["code"] == "CLINIC_MEMBERSHIP_REQUIRED"

    # 2) User still accesses /auth/me (sees A suspended, B active) and switches to Clinic B!
    r_me = multi_client.get("/api/v1/auth/me", headers=_headers(mt, mb))
    assert r_me.status_code == 200
    statuses = {m["clinic_id"]: m["membership_status"] for m in r_me.json()["memberships"]}
    assert statuses[str(clinic_a)] == "suspended"
    assert statuses[str(clinic_b)] == "active"

    r_sw = multi_client.post(
        "/api/v1/auth/active-clinic",
        json={"clinic_id": str(clinic_b)},
        headers=_headers(mt, mb, with_origin=True),
    )
    assert r_sw.status_code == 200
    mt2 = r_sw.json()["access_token"]
    mb2 = r_sw.json()["session_binding_token"]

    # 3) Clinic B profile succeeds, while receptionist is blocked from PATCH /members (no bleed!)
    assert (
        multi_client.get(
            f"/api/v1/clinics/{clinic_b}/profile", headers=_headers(mt2, mb2)
        ).status_code
        == 200
    )
    r_no_bleed = multi_client.patch(
        f"/api/v1/clinics/{clinic_b}/members/{multi_mem_b.id}",
        json={"role_codes": ["clinic_owner"]},
        headers=_headers(mt2, mb2),
    )
    assert r_no_bleed.status_code == 403
    assert r_no_bleed.json()["code"] == "INSUFFICIENT_PERMISSION"


def test_aal1_cannot_switch_into_or_out_of_mfa_mandatory_clinic_role(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    """Prevents an AAL1 password-only session from switching into an MFA-mandatory role
    (clinic_owner/clinic_admin) or hijacking/revoking an active MFA-mandatory clinic session."""
    app, auth_client, auth_repo, _ = _build_phase2_harness(
        test_settings, rsa_keypair, jwt_verifier, session_binding_manager, rate_limiter
    )
    clinic_a = generate_uuid7()
    clinic_b = generate_uuid7()
    uid = generate_uuid7()
    email = "dual.mfa@synthetic.example.com"

    auth_client.register_user(
        user_id=uid, email=email, password=TEST_PASSWORD, verified_factor_id="fac_dual"
    )
    auth_repo.seed_user(
        make_synthetic_user_state(
            user_id=uid,
            email=email,
            mfa_enforced_by_role=False,  # Account flag false; Clinic B role mandates MFA!
            active_clinic_id=clinic_a,
        )
    )
    auth_repo.seed_membership(clinic_id=clinic_a, user_id=uid, roles=("receptionist",))
    auth_repo.seed_membership(clinic_id=clinic_b, user_id=uid, roles=("clinic_owner",))

    client = TestClient(app)
    t1, b1 = _login_aal1(client, email)

    # AAL1 session CANNOT switch from receptionist Clinic A into clinic_owner Clinic B!
    r_blocked_in = client.post(
        "/api/v1/auth/active-clinic",
        json={"clinic_id": str(clinic_b)},
        headers=_headers(t1, b1, with_origin=True),
    )
    assert r_blocked_in.status_code == 403
    assert r_blocked_in.json()["code"] == "MFA_REQUIRED"
    assert auth_repo.users[uid].active_clinic_id == clinic_a

    # Elevate the SAME session to AAL2 -> switch into Clinic B succeeds!
    ch = client.post(
        "/api/v1/auth/mfa/challenge",
        json={"factor_id": "fac_dual"},
        headers=_headers(t1, b1),
    )
    assert ch.status_code == 200
    ver = client.post(
        "/api/v1/auth/mfa/verify",
        json={
            "factor_id": "fac_dual",
            "challenge_id": ch.json()["challenge_id"],
            "code": "123456",
        },
        headers=_headers(t1, b1),
    )
    assert ver.status_code == 200
    t2, b2 = ver.json()["access_token"], ver.json()["session_binding_token"]
    r_ok = client.post(
        "/api/v1/auth/active-clinic",
        json={"clinic_id": str(clinic_b)},
        headers=_headers(t2, b2, with_origin=True),
    )
    assert r_ok.status_code == 200
    assert auth_repo.users[uid].active_clinic_id == clinic_b

    # Now a second AAL1 login CANNOT switch out of active clinic_owner Clinic B to Clinic A!
    attacker_client = TestClient(app)
    at1, ab1 = _login_aal1(attacker_client, email)
    r_blocked_out = attacker_client.post(
        "/api/v1/auth/active-clinic",
        json={"clinic_id": str(clinic_a)},
        headers=_headers(at1, ab1, with_origin=True),
    )
    assert r_blocked_out.status_code == 403
    assert r_blocked_out.json()["code"] == "MFA_REQUIRED"
    assert auth_repo.users[uid].active_clinic_id == clinic_b


@pytest.mark.asyncio
async def test_concurrent_owner_updates_preserve_last_active_owner(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    """Deterministic local concurrency test verifying per-clinic serialization prevents two
    simultaneous PATCH requests from removing or suspending all active clinic owners."""
    app, auth_client, auth_repo, tenant_repo = _build_phase2_harness(
        test_settings, rsa_keypair, jwt_verifier, session_binding_manager, rate_limiter
    )
    clinic_a = generate_uuid7()
    owner_1 = generate_uuid7()
    owner_2 = generate_uuid7()

    for uid, em, fid in (
        (owner_1, "race.own1@synthetic.example.com", "fac_ro1"),
        (owner_2, "race.own2@synthetic.example.com", "fac_ro2"),
    ):
        auth_client.register_user(
            user_id=uid, email=em, password=TEST_PASSWORD, verified_factor_id=fid
        )
        auth_repo.seed_user(
            make_synthetic_user_state(
                user_id=uid, email=em, mfa_enforced_by_role=True, active_clinic_id=clinic_a
            )
        )

    mem_1 = auth_repo.seed_membership(clinic_id=clinic_a, user_id=owner_1, roles=("clinic_owner",))
    mem_2 = auth_repo.seed_membership(clinic_id=clinic_a, user_id=owner_2, roles=("clinic_owner",))

    sync_client = TestClient(app)
    t1, b1 = _login_aal2(sync_client, "race.own1@synthetic.example.com", "fac_ro1")
    t2, b2 = _login_aal2(sync_client, "race.own2@synthetic.example.com", "fac_ro2")

    def _active_owner_count() -> int:
        return sum(
            1
            for (cid, _), rec in auth_repo.memberships.items()
            if cid == clinic_a
            and rec.status == "active"
            and "clinic_owner" in (rec.roles or set())
        )

    def _install_two_party_barrier() -> None:
        arrived = 0
        release = asyncio.Event()

        async def _barrier() -> None:
            nonlocal arrived
            arrived += 1
            if arrived >= 2:
                release.set()
            await asyncio.wait_for(release.wait(), timeout=2.0)

        tenant_repo.on_before_clinic_lock = _barrier

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Case 1: Concurrent self-suspension vs self-demotion -> one 200, one 409
        _install_two_party_barrier()
        r_a, r_b = await asyncio.gather(
            client.patch(
                f"/api/v1/clinics/{clinic_a}/members/{mem_1.id}",
                json={"status": "suspended", "suspension_reason": "Self suspend race"},
                headers=_headers(t1, b1),
            ),
            client.patch(
                f"/api/v1/clinics/{clinic_a}/members/{mem_2.id}",
                json={"role_codes": ["doctor"]},
                headers=_headers(t2, b2),
            ),
        )
        statuses_1 = sorted(r.status_code for r in (r_a, r_b))
        assert statuses_1 == [200, 409]
        failed_1 = r_a if r_a.status_code == 409 else r_b
        assert failed_1.json()["code"] == "LAST_CLINIC_OWNER_PROTECTED"
        assert _active_owner_count() == 1

        # Restore both owners to active clinic_owner for Case 2
        mem_1.status = "active"
        mem_1.roles = {"clinic_owner"}
        mem_2.status = "active"
        mem_2.roles = {"clinic_owner"}
        assert _active_owner_count() == 2

        # Case 2: Concurrent mutual suspension -> winner 200, loser 403 after lock serialization
        _install_two_party_barrier()
        r_c, r_d = await asyncio.gather(
            client.patch(
                f"/api/v1/clinics/{clinic_a}/members/{mem_2.id}",
                json={"status": "suspended", "suspension_reason": "Mutual race A"},
                headers=_headers(t1, b1),
            ),
            client.patch(
                f"/api/v1/clinics/{clinic_a}/members/{mem_1.id}",
                json={"status": "suspended", "suspension_reason": "Mutual race B"},
                headers=_headers(t2, b2),
            ),
        )
        statuses_2 = sorted(r.status_code for r in (r_c, r_d))
        assert statuses_2 == [200, 403]
        failed_2 = r_c if r_c.status_code == 403 else r_d
        assert failed_2.json()["code"] == "CLINIC_MEMBERSHIP_REQUIRED"
        assert _active_owner_count() == 1
