"""End-to-end Auth Proxy, ADR-08, NEG-04B, NEG-17, and hardened ADR-03 tests.

Explicit verification boundary:
- Real Supabase Auth (GoTrue) issues stateless RS256/ES256 Access JWTs and does NOT revoke
  already-issued Access JWTs prior to `exp`.
- These tests verify FastAPI's server-side enforcement of `active_clinic_session_version` via
  cryptographically signed, access-token-bound `X-Clinic-Session` bindings, including:
  1) Immediate rejection of EVERY pre-switch session even within the same integer second (`iat`);
  2) Two rapid switches in the same second;
  3) Switching A -> B -> A and attempting reuse of an old A token;
  4) Old token attempting access to the newly active clinic (and swapped binding/JWT rejection);
  5) Selecting the already-active clinic (A -> A idempotent vs. suspended membership);
  6) Concurrent switch requests (atomic CAS -> 1 winner 200, 1 loser 409) and membership
     suspension both before commit and mid-switch during the GoTrue network call.
- Mock GoTrue calls verify FastAPI's adapter logic only; live GoTrue runtime behavior remains a
  staging verification requirement.
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
import uuid

import httpx
import jwt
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
    RSATestKeyPair,
    make_synthetic_user_state,
)

ALLOWED_ORIGIN = "http://localhost:5173"
TEST_PASSWORD = "SyntheticStrongPassword!2026"  # noqa: S105


async def _db_ok() -> bool:
    return True


def _auth_headers(
    access_token: str,
    binding_token: str,
    *,
    with_origin: bool = False,
) -> dict[str, str]:
    headers = {
        "Authorization": f"Bearer {access_token}",
        "X-Clinic-Session": binding_token,
    }
    if with_origin:
        headers["Origin"] = ALLOWED_ORIGIN
    return headers


def _build_test_harness(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
):
    auth_client = FakeSupabaseAuthClient(keypair=rsa_keypair)
    repo = InMemoryAuthRepository()
    app = create_app(
        settings=test_settings,
        rate_limiter=rate_limiter,
        jwt_verifier=jwt_verifier,
        session_binding_manager=session_binding_manager,
        auth_client=auth_client,
        auth_repository=repo,
        db_readiness_check=_db_ok,
        enable_maintenance_loop=False,
    )
    return app, auth_client, repo


def _login_and_elevate_aal2(
    client: TestClient, email: str, password: str, factor_id: str
) -> tuple[str, str, str]:
    login_resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert login_resp.status_code == 200
    body = login_resp.json()
    aal1_token = body["access_token"]
    aal1_binding = body["session_binding_token"]
    assert "refresh_token" not in body

    ch_resp = client.post(
        "/api/v1/auth/mfa/challenge",
        json={"factor_id": factor_id},
        headers=_auth_headers(aal1_token, aal1_binding),
    )
    assert ch_resp.status_code == 200
    challenge_id = ch_resp.json()["challenge_id"]

    ver_resp = client.post(
        "/api/v1/auth/mfa/verify",
        json={"factor_id": factor_id, "challenge_id": challenge_id, "code": "123456"},
        headers=_auth_headers(aal1_token, aal1_binding),
    )
    assert ver_resp.status_code == 200
    data = ver_resp.json()
    assert data["aal"] == "aal2"
    refresh_cookie = client.cookies.get("cs_refresh_token")
    assert refresh_cookie is not None
    return data["access_token"], data["session_binding_token"], refresh_cookie


async def _async_login_and_elevate_aal2(
    client: httpx.AsyncClient, email: str, password: str, factor_id: str
) -> tuple[str, str]:
    login_resp = await client.post(
        "/api/v1/auth/login", json={"email": email, "password": password}
    )
    assert login_resp.status_code == 200
    body = login_resp.json()
    aal1_token = body["access_token"]
    aal1_binding = body["session_binding_token"]

    ch_resp = await client.post(
        "/api/v1/auth/mfa/challenge",
        json={"factor_id": factor_id},
        headers=_auth_headers(aal1_token, aal1_binding),
    )
    assert ch_resp.status_code == 200
    challenge_id = ch_resp.json()["challenge_id"]

    ver_resp = await client.post(
        "/api/v1/auth/mfa/verify",
        json={"factor_id": factor_id, "challenge_id": challenge_id, "code": "123456"},
        headers=_auth_headers(aal1_token, aal1_binding),
    )
    assert ver_resp.status_code == 200
    data = ver_resp.json()
    assert data["aal"] == "aal2"
    return data["access_token"], data["session_binding_token"]


def _jwt_iat(raw_jwt: str) -> int:
    claims = jwt.decode(raw_jwt, options={"verify_signature": False})
    return int(claims["iat"])


def test_login_cookie_attributes_refresh_origin_csrf_and_forgot_redirect(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    app, auth_client, repo = _build_test_harness(
        test_settings, rsa_keypair, jwt_verifier, session_binding_manager, rate_limiter
    )
    uid = generate_uuid7()
    email = "reception.one@synthetic.example.com"
    auth_client.register_user(user_id=uid, email=email, password=TEST_PASSWORD)
    repo.seed_user(
        make_synthetic_user_state(
            user_id=uid, email=email, full_name="Reception One", mfa_enforced_by_role=False
        )
    )

    client = TestClient(app)
    r_login = client.post("/api/v1/auth/login", json={"email": email, "password": TEST_PASSWORD})
    assert r_login.status_code == 200
    login_data = r_login.json()
    assert "refresh_token" not in login_data
    assert login_data["session_binding_token"].startswith("csb1.")
    set_cookie = r_login.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie
    assert "samesite=strict" in set_cookie
    assert "path=/api/v1/auth" in set_cookie

    # Refresh WITHOUT Origin or with evil Origin -> 403 INVALID_ORIGIN
    assert client.post("/api/v1/auth/refresh").status_code == 403
    assert (
        client.post(
            "/api/v1/auth/refresh", headers={"Origin": "https://evil.example"}
        ).status_code
        == 403
    )

    # Refresh WITH allowed Origin -> 200, rotates refresh cookie & issues fresh binding
    old_cookie = client.cookies.get("cs_refresh_token")
    r_ref = client.post("/api/v1/auth/refresh", headers={"Origin": ALLOWED_ORIGIN})
    assert r_ref.status_code == 200
    assert "refresh_token" not in r_ref.json()
    assert r_ref.json()["session_binding_token"].startswith("csb1.")
    assert client.cookies.get("cs_refresh_token") != old_cookie

    # Password forgot strictly injects server-owned redirect_to and rejects extra client fields
    r_forgot_bad = client.post(
        "/api/v1/auth/password/forgot",
        json={"email": email, "redirect_to": "https://phishing.example/steal"},
    )
    assert r_forgot_bad.status_code == 422

    r_forgot_ok = client.post("/api/v1/auth/password/forgot", json={"email": email})
    assert r_forgot_ok.status_code == 202
    assert auth_client.recorded_redirects == [test_settings.password_reset_redirect_url]


def test_session_binding_required_tamper_proof_and_access_token_bound(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    """Proves `active_clinic_session_version` cannot be bypassed by omitting, forging,
    or swapping `X-Clinic-Session` across access tokens."""
    app, auth_client, repo = _build_test_harness(
        test_settings, rsa_keypair, jwt_verifier, session_binding_manager, rate_limiter
    )
    uid = generate_uuid7()
    clinic_a = generate_uuid7()
    clinic_b = generate_uuid7()
    email = "binding.check@synthetic.example.com"
    auth_client.register_user(user_id=uid, email=email, password=TEST_PASSWORD)
    repo.seed_user(
        make_synthetic_user_state(
            user_id=uid, email=email, mfa_enforced_by_role=False, active_clinic_id=clinic_a
        ),
        clinic_ids={clinic_a, clinic_b},
    )

    client = TestClient(app)
    r_login = client.post("/api/v1/auth/login", json={"email": email, "password": TEST_PASSWORD})
    assert r_login.status_code == 200
    t0 = r_login.json()["access_token"]
    b0 = r_login.json()["session_binding_token"]

    # 1) Omitting X-Clinic-Session MUST fail closed (401) on ALL protected routes
    r_missing_me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {t0}"})
    assert r_missing_me.status_code == 401
    assert r_missing_me.json()["code"] == "MISSING_SESSION_BINDING"

    r_missing_clinic = client.get(
        f"/api/v1/clinics/{clinic_a}/session-check",
        headers={"Authorization": f"Bearer {t0}"},
    )
    assert r_missing_clinic.status_code == 401
    assert r_missing_clinic.json()["code"] == "MISSING_SESSION_BINDING"

    # 2) Tampering with the `ver` field in X-Clinic-Session MUST fail signature verification
    prefix, body_b64, sig = b0.split(".")
    padded = body_b64 + "=" * (-len(body_b64) % 4)
    decoded = json.loads(base64.urlsafe_b64decode(padded))
    decoded["ver"] = 999
    forged_body = (
        base64.urlsafe_b64encode(json.dumps(decoded, separators=(",", ":")).encode())
        .rstrip(b"=")
        .decode("ascii")
    )
    forged_binding = f"{prefix}.{forged_body}.{sig}"
    r_forged = client.get("/api/v1/auth/me", headers=_auth_headers(t0, forged_binding))
    assert r_forged.status_code == 401
    assert r_forged.json()["code"] == "INVALID_SESSION_BINDING"

    # 3) Swapping a post-switch binding onto a pre-switch JWT MUST fail `ath` digest check!
    r_sw = client.post(
        "/api/v1/auth/active-clinic",
        json={"clinic_id": str(clinic_b)},
        headers=_auth_headers(t0, b0, with_origin=True),
    )
    assert r_sw.status_code == 200
    b1 = r_sw.json()["session_binding_token"]
    # Swapping b1 (ver=1) onto a distinct JWT MUST fail `ath` digest verification!
    r_swapped = client.get(
        f"/api/v1/clinics/{clinic_b}/session-check",
        headers=_auth_headers(
            rsa_keypair.issue_token(user_id=uid, email=email, aal="aal1"),
            b1,
        ),
    )
    assert r_swapped.status_code == 401
    assert r_swapped.json()["code"] == "SESSION_BINDING_MISMATCH"


def test_neg17_mfa_aal2_enforced_and_last_factor_protected(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    app, auth_client, repo = _build_test_harness(
        test_settings, rsa_keypair, jwt_verifier, session_binding_manager, rate_limiter
    )
    uid = generate_uuid7()
    clinic_a = generate_uuid7()
    email = "doctor.mfa@synthetic.example.com"
    auth_client.register_user(
        user_id=uid, email=email, password=TEST_PASSWORD, verified_factor_id="fac_primary"
    )
    repo.seed_user(
        make_synthetic_user_state(
            user_id=uid,
            email=email,
            mfa_enforced_by_role=True,
            active_clinic_id=clinic_a,
        ),
        clinic_ids={clinic_a},
    )

    client = TestClient(app)
    r_login = client.post("/api/v1/auth/login", json={"email": email, "password": TEST_PASSWORD})
    assert r_login.status_code == 200
    aal1_token = r_login.json()["access_token"]
    aal1_binding = r_login.json()["session_binding_token"]
    assert r_login.json()["mfa_required"] is True

    # NEG-17: AAL1 session MUST be rejected with 403 MFA_REQUIRED on protected clinic route
    r_blocked = client.get(
        f"/api/v1/clinics/{clinic_a}/session-check",
        headers=_auth_headers(aal1_token, aal1_binding),
    )
    assert r_blocked.status_code == 403
    assert r_blocked.json()["code"] == "MFA_REQUIRED"

    # Elevate to AAL2 -> protected clinic route succeeds!
    aal2_token, aal2_binding, _ = _login_and_elevate_aal2(
        client, email, TEST_PASSWORD, "fac_primary"
    )
    r_ok = client.get(
        f"/api/v1/clinics/{clinic_a}/session-check",
        headers=_auth_headers(aal2_token, aal2_binding),
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["aal"] == "aal2"

    # Removing final verified MFA factor for MFA-mandatory role is blocked (409)!
    r_del = client.delete(
        "/api/v1/auth/mfa/factors/fac_primary",
        headers=_auth_headers(aal2_token, aal2_binding),
    )
    assert r_del.status_code == 409
    assert r_del.json()["code"] == "MFA_LAST_FACTOR_PROTECTED"


def test_neg04b_logout_all_immediately_revokes_other_device_even_same_second(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    app, auth_client, repo = _build_test_harness(
        test_settings, rsa_keypair, jwt_verifier, session_binding_manager, rate_limiter
    )
    # Pin GoTrue clock to ONE exact integer second so all JWTs share identical `iat`
    auth_client.fixed_epoch_seconds = int(time.time())
    uid = generate_uuid7()
    email = "admin.rev@synthetic.example.com"
    auth_client.register_user(user_id=uid, email=email, password=TEST_PASSWORD)
    repo.seed_user(
        make_synthetic_user_state(user_id=uid, email=email, mfa_enforced_by_role=False)
    )

    dev1 = TestClient(app)
    dev2 = TestClient(app)
    l1 = dev1.post("/api/v1/auth/login", json={"email": email, "password": TEST_PASSWORD}).json()
    l2 = dev2.post("/api/v1/auth/login", json={"email": email, "password": TEST_PASSWORD}).json()
    assert _jwt_iat(l1["access_token"]) == _jwt_iat(l2["access_token"])

    assert (
        dev2.get(
            "/api/v1/auth/me",
            headers=_auth_headers(l2["access_token"], l2["session_binding_token"]),
        ).status_code
        == 200
    )

    # Device 1 calls logout-all -> Device 2 fails IMMEDIATELY even within the exact same second!
    assert (
        dev1.post(
            "/api/v1/auth/logout-all",
            headers=_auth_headers(l1["access_token"], l1["session_binding_token"]),
        ).status_code
        == 200
    )
    r_dev2 = dev2.get(
        "/api/v1/auth/me",
        headers=_auth_headers(l2["access_token"], l2["session_binding_token"]),
    )
    assert r_dev2.status_code == 401
    assert r_dev2.json()["code"] == "SESSION_REVOKED"
    assert dev2.post("/api/v1/auth/refresh", headers={"Origin": ALLOWED_ORIGIN}).status_code == 401


@pytest.mark.asyncio
async def test_adr03_switch_immediately_rejects_every_pre_switch_session_same_second(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    """Proves switching A -> B immediately rejects EVERY pre-switch session (Device 1 old
    and Device 2 old) on ALL protected routes even when every JWT has the exact same `iat`,
    WITHOUT assuming GoTrue revokes already-issued Access JWTs."""
    app, auth_client, repo = _build_test_harness(
        test_settings, rsa_keypair, jwt_verifier, session_binding_manager, rate_limiter
    )
    # Pin GoTrue clock to a single exact integer second T!
    fixed_t = int(time.time())
    auth_client.fixed_epoch_seconds = fixed_t

    uid = generate_uuid7()
    clinic_a = generate_uuid7()
    clinic_b = generate_uuid7()
    clinic_c_unauthorized = generate_uuid7()
    email = "doctor.multiclinic@synthetic.example.com"

    auth_client.register_user(
        user_id=uid, email=email, password=TEST_PASSWORD, verified_factor_id="fac_doc"
    )
    repo.seed_user(
        make_synthetic_user_state(
            user_id=uid,
            email=email,
            full_name="Dr. Multi Clinic",
            mfa_enforced_by_role=True,
            active_clinic_id=clinic_a,
        ),
        clinic_ids={clinic_a, clinic_b},
    )

    device_1 = TestClient(app)
    device_2 = TestClient(app)

    d1_jwt_v0, d1_bind_v0, _ = _login_and_elevate_aal2(device_1, email, TEST_PASSWORD, "fac_doc")
    d2_jwt_v0, d2_bind_v0, _ = _login_and_elevate_aal2(device_2, email, TEST_PASSWORD, "fac_doc")

    assert _jwt_iat(d1_jwt_v0) == fixed_t
    assert _jwt_iat(d2_jwt_v0) == fixed_t

    assert (
        device_1.get(
            f"/api/v1/clinics/{clinic_a}/session-check",
            headers=_auth_headers(d1_jwt_v0, d1_bind_v0),
        ).status_code
        == 200
    )
    assert (
        device_2.get(
            f"/api/v1/clinics/{clinic_a}/session-check",
            headers=_auth_headers(d2_jwt_v0, d2_bind_v0),
        ).status_code
        == 200
    )

    # Unauthorized Clinic C switch fails closed without mutating version or active_clinic_id
    r_unauth = device_1.post(
        "/api/v1/auth/active-clinic",
        json={"clinic_id": str(clinic_c_unauthorized)},
        headers=_auth_headers(d1_jwt_v0, d1_bind_v0, with_origin=True),
    )
    assert r_unauth.status_code == 403
    assert r_unauth.json()["code"] == "CLINIC_MEMBERSHIP_REQUIRED"
    assert repo.users[uid].active_clinic_id == clinic_a
    assert repo.users[uid].active_clinic_session_version == 0

    # Device 1 switches Clinic A -> Clinic B AT THE EXACT SAME SECOND `fixed_t`!
    r_switch = device_1.post(
        "/api/v1/auth/active-clinic",
        json={"clinic_id": str(clinic_b)},
        headers=_auth_headers(d1_jwt_v0, d1_bind_v0, with_origin=True),
    )
    assert r_switch.status_code == 200
    sw = r_switch.json()
    d1_jwt_v1 = sw["access_token"]
    d1_bind_v1 = sw["session_binding_token"]
    assert _jwt_iat(d1_jwt_v1) == fixed_t  # Same integer second as pre-switch JWTs!
    assert uuid.UUID(sw["active_clinic_id"]) == clinic_b
    assert sw["active_clinic_session_version"] == 1
    assert sw["switched"] is True
    assert sw["other_sessions_revoked"] is True

    # Confirm raw GoTrue JWTs from before the switch are STILL cryptographically valid
    # (real GoTrue cannot revoke issued Access JWTs — FastAPI version binding rejects them!)
    assert (await jwt_verifier.verify_access_token(d2_jwt_v0)).user_id == uid
    assert (await jwt_verifier.verify_access_token(d1_jwt_v0)).user_id == uid

    # 1) Device 1's NEW (v1) session succeeds on Clinic B & /me, and is blocked on Clinic A (403)
    assert (
        device_1.get(
            f"/api/v1/clinics/{clinic_b}/session-check",
            headers=_auth_headers(d1_jwt_v1, d1_bind_v1),
        ).status_code
        == 200
    )
    r_d1_old_clinic = device_1.get(
        f"/api/v1/clinics/{clinic_a}/session-check",
        headers=_auth_headers(d1_jwt_v1, d1_bind_v1),
    )
    assert r_d1_old_clinic.status_code == 403
    assert r_d1_old_clinic.json()["code"] == "ACTIVE_CLINIC_MISMATCH"

    # 2) Device 2's pre-switch session (v0) is IMMEDIATELY rejected on /me, Clinic A, AND Clinic B!
    for path in (
        "/api/v1/auth/me",
        f"/api/v1/clinics/{clinic_a}/session-check",
        f"/api/v1/clinics/{clinic_b}/session-check",
    ):
        r_d2 = device_2.get(path, headers=_auth_headers(d2_jwt_v0, d2_bind_v0))
        assert r_d2.status_code == 401
        assert r_d2.json()["code"] == "SESSION_SUPERSEDED_BY_CLINIC_SWITCH"

    # 3) Device 1's OWN pre-switch session (v0) is ALSO immediately rejected everywhere!
    for path in (
        "/api/v1/auth/me",
        f"/api/v1/clinics/{clinic_a}/session-check",
        f"/api/v1/clinics/{clinic_b}/session-check",
    ):
        r_d1_old = device_1.get(path, headers=_auth_headers(d1_jwt_v0, d1_bind_v0))
        assert r_d1_old.status_code == 401
        assert r_d1_old.json()["code"] == "SESSION_SUPERSEDED_BY_CLINIC_SWITCH"

    # 4) Simulated GoTrue adapter called logout(scope="others"); Device 2 refresh fails 401
    assert "others" in [scope for _, scope in auth_client.logout_calls]
    assert (
        device_2.post("/api/v1/auth/refresh", headers={"Origin": ALLOWED_ORIGIN}).status_code
        == 401
    )

    # 5) NEG-05 preservation: clinic switch NEVER touches global `sessions_revoked_before`
    assert repo.users[uid].sessions_revoked_before is None


def test_adr03_two_rapid_switches_in_same_second(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    """Two rapid switches A -> B -> C within ONE integer second increment version 0 -> 1 -> 2
    and invalidate both v0 and v1 immediately despite identical JWT `iat`."""
    app, auth_client, repo = _build_test_harness(
        test_settings, rsa_keypair, jwt_verifier, session_binding_manager, rate_limiter
    )
    fixed_t = int(time.time())
    auth_client.fixed_epoch_seconds = fixed_t

    uid = generate_uuid7()
    clinic_a, clinic_b, clinic_c = generate_uuid7(), generate_uuid7(), generate_uuid7()
    email = "rapid.switch@synthetic.example.com"
    auth_client.register_user(user_id=uid, email=email, password=TEST_PASSWORD)
    repo.seed_user(
        make_synthetic_user_state(
            user_id=uid, email=email, mfa_enforced_by_role=False, active_clinic_id=clinic_a
        ),
        clinic_ids={clinic_a, clinic_b, clinic_c},
    )

    client = TestClient(app)
    r0 = client.post("/api/v1/auth/login", json={"email": email, "password": TEST_PASSWORD}).json()
    t0, b0 = r0["access_token"], r0["session_binding_token"]

    # Rapid switch #1: A -> B (ver 0 -> 1) at second `fixed_t`
    r1_resp = client.post(
        "/api/v1/auth/active-clinic",
        json={"clinic_id": str(clinic_b)},
        headers=_auth_headers(t0, b0, with_origin=True),
    )
    assert r1_resp.status_code == 200
    r1 = r1_resp.json()
    t1, b1 = r1["access_token"], r1["session_binding_token"]
    assert r1["active_clinic_session_version"] == 1

    # Rapid switch #2: B -> C (ver 1 -> 2) at the EXACT SAME second `fixed_t`
    r2_resp = client.post(
        "/api/v1/auth/active-clinic",
        json={"clinic_id": str(clinic_c)},
        headers=_auth_headers(t1, b1, with_origin=True),
    )
    assert r2_resp.status_code == 200
    r2 = r2_resp.json()
    t2, b2 = r2["access_token"], r2["session_binding_token"]
    assert r2["active_clinic_session_version"] == 2

    # All three JWTs share the exact same integer-second `iat`
    assert _jwt_iat(t0) == _jwt_iat(t1) == _jwt_iat(t2) == fixed_t

    # Both v0 and v1 MUST be rejected everywhere (401 SESSION_SUPERSEDED_BY_CLINIC_SWITCH)
    for stale_t, stale_b in ((t0, b0), (t1, b1)):
        for target in (clinic_a, clinic_b, clinic_c):
            resp = client.get(
                f"/api/v1/clinics/{target}/session-check",
                headers=_auth_headers(stale_t, stale_b),
            )
            assert resp.status_code == 401
            assert resp.json()["code"] == "SESSION_SUPERSEDED_BY_CLINIC_SWITCH"

    # Only v2 succeeds on Clinic C
    assert (
        client.get(
            f"/api/v1/clinics/{clinic_c}/session-check",
            headers=_auth_headers(t2, b2),
        ).status_code
        == 200
    )


def test_adr03_switch_a_to_b_to_a_blocks_reuse_of_old_a_token(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    """Switching A -> B -> A within the SAME second permanently invalidates old Clinic A tokens
    from v0 even though Clinic A is active again at v2."""
    app, auth_client, repo = _build_test_harness(
        test_settings, rsa_keypair, jwt_verifier, session_binding_manager, rate_limiter
    )
    fixed_t = int(time.time())
    auth_client.fixed_epoch_seconds = fixed_t

    uid = generate_uuid7()
    clinic_a, clinic_b = generate_uuid7(), generate_uuid7()
    email = "aba.replay@synthetic.example.com"
    auth_client.register_user(user_id=uid, email=email, password=TEST_PASSWORD)
    repo.seed_user(
        make_synthetic_user_state(
            user_id=uid, email=email, mfa_enforced_by_role=False, active_clinic_id=clinic_a
        ),
        clinic_ids={clinic_a, clinic_b},
    )

    dev1 = TestClient(app)
    dev2 = TestClient(app)
    l1 = dev1.post("/api/v1/auth/login", json={"email": email, "password": TEST_PASSWORD}).json()
    l2 = dev2.post("/api/v1/auth/login", json={"email": email, "password": TEST_PASSWORD}).json()

    old_d1_a = (l1["access_token"], l1["session_binding_token"])
    old_d2_a = (l2["access_token"], l2["session_binding_token"])

    # A -> B (ver 0 -> 1)
    sw_b = dev1.post(
        "/api/v1/auth/active-clinic",
        json={"clinic_id": str(clinic_b)},
        headers=_auth_headers(*old_d1_a, with_origin=True),
    )
    assert sw_b.status_code == 200
    pair_b_v1 = (sw_b.json()["access_token"], sw_b.json()["session_binding_token"])

    # B -> A (ver 1 -> 2) in the EXACT SAME second!
    sw_a2 = dev1.post(
        "/api/v1/auth/active-clinic",
        json={"clinic_id": str(clinic_a)},
        headers=_auth_headers(*pair_b_v1, with_origin=True),
    )
    assert sw_a2.status_code == 200
    assert sw_a2.json()["active_clinic_session_version"] == 2
    pair_a_v2 = (sw_a2.json()["access_token"], sw_a2.json()["session_binding_token"])

    # Clinic A is active again, yet EVERY old Clinic A (v0) and Clinic B (v1) token MUST fail!
    for stale_pair in (old_d1_a, old_d2_a, pair_b_v1):
        resp = dev1.get(
            f"/api/v1/clinics/{clinic_a}/session-check",
            headers=_auth_headers(*stale_pair),
        )
        assert resp.status_code == 401
        assert resp.json()["code"] == "SESSION_SUPERSEDED_BY_CLINIC_SWITCH"

    # Re-posting A -> A with old A v0 token MUST ALSO fail (cannot revive stale session!)
    r_revive = dev2.post(
        "/api/v1/auth/active-clinic",
        json={"clinic_id": str(clinic_a)},
        headers=_auth_headers(*old_d2_a, with_origin=True),
    )
    assert r_revive.status_code == 401
    assert r_revive.json()["code"] == "SESSION_SUPERSEDED_BY_CLINIC_SWITCH"

    # Fresh v2 Clinic A session succeeds!
    assert (
        dev1.get(
            f"/api/v1/clinics/{clinic_a}/session-check",
            headers=_auth_headers(*pair_a_v2),
        ).status_code
        == 200
    )


def test_adr03_selecting_already_active_clinic_is_idempotent_and_checks_membership(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    """Selecting already-active Clinic A is an idempotent no-op (no version bump, no GoTrue
    churn) while still enforcing active clinic membership fail-closed."""
    app, auth_client, repo = _build_test_harness(
        test_settings, rsa_keypair, jwt_verifier, session_binding_manager, rate_limiter
    )
    uid = generate_uuid7()
    clinic_a = generate_uuid7()
    email = "idempotent.a@synthetic.example.com"
    auth_client.register_user(user_id=uid, email=email, password=TEST_PASSWORD)
    repo.seed_user(
        make_synthetic_user_state(
            user_id=uid, email=email, mfa_enforced_by_role=False, active_clinic_id=clinic_a
        ),
        clinic_ids={clinic_a},
    )

    dev1 = TestClient(app)
    dev2 = TestClient(app)
    l1 = dev1.post("/api/v1/auth/login", json={"email": email, "password": TEST_PASSWORD}).json()
    l2 = dev2.post("/api/v1/auth/login", json={"email": email, "password": TEST_PASSWORD}).json()

    # Selecting already-active Clinic A -> 200 idempotent, ver stays 0, zero logout calls!
    r_same = dev1.post(
        "/api/v1/auth/active-clinic",
        json={"clinic_id": str(clinic_a)},
        headers=_auth_headers(l1["access_token"], l1["session_binding_token"], with_origin=True),
    )
    assert r_same.status_code == 200
    data = r_same.json()
    assert data["switched"] is False
    assert data["other_sessions_revoked"] is False
    assert data["active_clinic_session_version"] == 0
    assert auth_client.logout_calls == []

    # Both Device 1 and Device 2 (same active Clinic A, ver=0) remain valid
    assert (
        dev2.get(
            f"/api/v1/clinics/{clinic_a}/session-check",
            headers=_auth_headers(l2["access_token"], l2["session_binding_token"]),
        ).status_code
        == 200
    )

    # If membership in Clinic A is suspended, selecting A -> A MUST fail closed (403)!
    repo.suspend_membership(uid, clinic_a)
    r_suspended = dev1.post(
        "/api/v1/auth/active-clinic",
        json={"clinic_id": str(clinic_a)},
        headers=_auth_headers(l1["access_token"], l1["session_binding_token"], with_origin=True),
    )
    assert r_suspended.status_code == 403
    assert r_suspended.json()["code"] == "CLINIC_MEMBERSHIP_REQUIRED"


@pytest.mark.asyncio
async def test_adr03_concurrent_switches_atomic_cas_one_winner_one_conflict(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    """Two simultaneous switch requests (Device 1: A -> B, Device 2: A -> C) racing at ver=0
    serialize atomically: exactly one wins (200, ver=1), the loser gets 409 CONCURRENT_CLINIC_SWITCH
    without calling GoTrue logout or corrupting the winner's active clinic."""
    app, auth_client, repo = _build_test_harness(
        test_settings, rsa_keypair, jwt_verifier, session_binding_manager, rate_limiter
    )
    uid = generate_uuid7()
    clinic_a, clinic_b, clinic_c = generate_uuid7(), generate_uuid7(), generate_uuid7()
    email = "concurrent.switch@synthetic.example.com"
    auth_client.register_user(
        user_id=uid, email=email, password=TEST_PASSWORD, verified_factor_id="fac_conc"
    )
    repo.seed_user(
        make_synthetic_user_state(
            user_id=uid, email=email, mfa_enforced_by_role=True, active_clinic_id=clinic_a
        ),
        clinic_ids={clinic_a, clinic_b, clinic_c},
    )

    transport = httpx.ASGITransport(app=app)
    async with (
        httpx.AsyncClient(transport=transport, base_url="http://testserver") as dev1,
        httpx.AsyncClient(transport=transport, base_url="http://testserver") as dev2,
    ):
        d1_t, d1_b = await _async_login_and_elevate_aal2(dev1, email, TEST_PASSWORD, "fac_conc")
        d2_t, d2_b = await _async_login_and_elevate_aal2(dev2, email, TEST_PASSWORD, "fac_conc")

        # Barrier forces both coroutines to arrive at commit_active_clinic_switch simultaneously!
        arrived = 0
        both_ready = asyncio.Event()

        async def _sync_barrier() -> None:
            nonlocal arrived
            arrived += 1
            if arrived >= 2:
                both_ready.set()
            await both_ready.wait()

        repo.on_before_commit_lock = _sync_barrier

        resp1, resp2 = await asyncio.gather(
            dev1.post(
                "/api/v1/auth/active-clinic",
                json={"clinic_id": str(clinic_b)},
                headers=_auth_headers(d1_t, d1_b, with_origin=True),
            ),
            dev2.post(
                "/api/v1/auth/active-clinic",
                json={"clinic_id": str(clinic_c)},
                headers=_auth_headers(d2_t, d2_b, with_origin=True),
            ),
        )

        statuses = sorted([resp1.status_code, resp2.status_code])
        assert statuses == [200, 409]

        winner_resp = resp1 if resp1.status_code == 200 else resp2
        loser_resp = resp2 if resp1.status_code == 200 else resp1
        winner_client = dev1 if resp1.status_code == 200 else dev2

        assert loser_resp.json()["code"] == "CONCURRENT_CLINIC_SWITCH"
        win_body = winner_resp.json()
        winning_clinic = uuid.UUID(win_body["active_clinic_id"])
        assert winning_clinic in {clinic_b, clinic_c}
        assert win_body["active_clinic_session_version"] == 1
        assert repo.users[uid].active_clinic_id == winning_clinic
        assert repo.users[uid].active_clinic_session_version == 1

        # Loser NEVER called GoTrue logout; only the single winning request called scope=others!
        assert len(auth_client.logout_calls) == 1
        assert auth_client.logout_calls[0][1] == "others"

        # Winning new session works on winning clinic; both pre-switch v0 sessions fail 401!
        assert (
            await winner_client.get(
                f"/api/v1/clinics/{winning_clinic}/session-check",
                headers=_auth_headers(win_body["access_token"], win_body["session_binding_token"]),
            )
        ).status_code == 200
        assert (
            await dev1.get(
                f"/api/v1/clinics/{winning_clinic}/session-check",
                headers=_auth_headers(d1_t, d1_b),
            )
        ).status_code == 401
        assert (
            await dev2.get(
                f"/api/v1/clinics/{winning_clinic}/session-check",
                headers=_auth_headers(d2_t, d2_b),
            )
        ).status_code == 401


@pytest.mark.asyncio
async def test_adr03_membership_suspended_before_and_during_switch_fails_closed(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    session_binding_manager: SessionBindingManager,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    """Proves fail-closed handling when target clinic membership is suspended:
    (a) right before the atomic DB commit lock -> DB unchanged, 403;
    (b) mid-switch during the GoTrue network call -> active_clinic_id cleared to None,
        version bumped again, cookie cleared, no binding minted, 403, NEG-05 intact."""
    app, auth_client, repo = _build_test_harness(
        test_settings, rsa_keypair, jwt_verifier, session_binding_manager, rate_limiter
    )
    uid = generate_uuid7()
    clinic_a, clinic_b, clinic_c = generate_uuid7(), generate_uuid7(), generate_uuid7()
    email = "suspend.race@synthetic.example.com"
    auth_client.register_user(user_id=uid, email=email, password=TEST_PASSWORD)
    repo.seed_user(
        make_synthetic_user_state(
            user_id=uid, email=email, mfa_enforced_by_role=False, active_clinic_id=clinic_a
        ),
        clinic_ids={clinic_a, clinic_b, clinic_c},
    )

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        login = (
            await client.post(
                "/api/v1/auth/login", json={"email": email, "password": TEST_PASSWORD}
            )
        ).json()
        t0, b0 = login["access_token"], login["session_binding_token"]

        # (a) Membership in Clinic C suspended right before DB commit lock
        async def _suspend_c_before_lock() -> None:
            repo.suspend_membership(uid, clinic_c)

        repo.on_before_commit_lock = _suspend_c_before_lock
        r_pre = await client.post(
            "/api/v1/auth/active-clinic",
            json={"clinic_id": str(clinic_c)},
            headers=_auth_headers(t0, b0, with_origin=True),
        )
        assert r_pre.status_code == 403
        assert r_pre.json()["code"] == "CLINIC_MEMBERSHIP_REQUIRED"
        assert repo.users[uid].active_clinic_id == clinic_a
        assert repo.users[uid].active_clinic_session_version == 0
        assert auth_client.logout_calls == []
        repo.on_before_commit_lock = None

        # (b) Membership in Clinic B suspended MID-SWITCH during GoTrue refresh_session!
        async def _suspend_b_mid_switch() -> None:
            repo.suspend_membership(uid, clinic_b)

        auth_client.on_before_refresh = _suspend_b_mid_switch
        r_mid = await client.post(
            "/api/v1/auth/active-clinic",
            json={"clinic_id": str(clinic_b)},
            headers=_auth_headers(t0, b0, with_origin=True),
        )
        assert r_mid.status_code == 403
        assert r_mid.json()["code"] == "CLINIC_MEMBERSHIP_REQUIRED"
        assert "session_binding_token" not in r_mid.json()

        # Fail-closed cleanup: active_clinic_id cleared to None & version bumped past committed v1!
        assert repo.users[uid].active_clinic_id is None
        assert repo.users[uid].active_clinic_session_version == 2
        # NEG-05 preserved: clinic suspension did NOT trigger global sessions_revoked_before!
        assert repo.users[uid].sessions_revoked_before is None

        # Pre-switch v0 token is dead (401)
        assert (
            await client.get(
                f"/api/v1/clinics/{clinic_a}/session-check",
                headers=_auth_headers(t0, b0),
            )
        ).status_code == 401
