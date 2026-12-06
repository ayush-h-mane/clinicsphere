"""Tests for /health/* probes, security headers, X-Request-Id, and RFC 7807 errors."""

from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.ratelimit.sqlite_wal import SQLiteWALRateLimiter
from app.core.security.jwks import JWKSJwtVerifier
from app.main import create_app
from tests.conftest import FakeSupabaseAuthClient, InMemoryAuthRepository, RSATestKeyPair


async def _db_ok() -> bool:
    return True


async def _db_down() -> bool:
    return False


def test_health_live_and_security_headers(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    app = create_app(
        settings=test_settings,
        rate_limiter=rate_limiter,
        jwt_verifier=jwt_verifier,
        auth_client=FakeSupabaseAuthClient(keypair=rsa_keypair),
        auth_repository=InMemoryAuthRepository(),
        db_readiness_check=_db_ok,
        enable_maintenance_loop=False,
    )
    client = TestClient(app)

    req_id = str(uuid.uuid4())
    resp = client.get("/health/live", headers={"X-Request-Id": req_id})
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}
    assert resp.headers["X-Request-Id"] == req_id
    assert resp.headers["Cache-Control"] == "no-store, private"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"

    # Malformed X-Request-Id must be replaced with a valid UUID
    resp_bad = client.get("/health/live", headers={"X-Request-Id": "not-a-uuid"})
    assert resp_bad.status_code == 200
    assert uuid.UUID(resp_bad.headers["X-Request-Id"])


def test_health_ready_ok_and_degraded(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    app_ok = create_app(
        settings=test_settings,
        rate_limiter=rate_limiter,
        jwt_verifier=jwt_verifier,
        auth_client=FakeSupabaseAuthClient(keypair=rsa_keypair),
        auth_repository=InMemoryAuthRepository(),
        db_readiness_check=_db_ok,
        enable_maintenance_loop=False,
    )
    r_ok = TestClient(app_ok).get("/health/ready")
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "ready"

    app_down = create_app(
        settings=test_settings,
        rate_limiter=rate_limiter,
        jwt_verifier=jwt_verifier,
        auth_client=FakeSupabaseAuthClient(keypair=rsa_keypair),
        auth_repository=InMemoryAuthRepository(),
        db_readiness_check=_db_down,
        enable_maintenance_loop=False,
    )
    r_down = TestClient(app_down).get("/health/ready")
    assert r_down.status_code == 503
    assert r_down.json()["checks"]["database"] == "unavailable"


def test_rfc7807_problem_details_on_validation_and_not_found(
    test_settings: Settings,
    rsa_keypair: RSATestKeyPair,
    jwt_verifier: JWKSJwtVerifier,
    rate_limiter: SQLiteWALRateLimiter,
) -> None:
    app = create_app(
        settings=test_settings,
        rate_limiter=rate_limiter,
        jwt_verifier=jwt_verifier,
        auth_client=FakeSupabaseAuthClient(keypair=rsa_keypair),
        auth_repository=InMemoryAuthRepository(),
        db_readiness_check=_db_ok,
        enable_maintenance_loop=False,
    )
    client = TestClient(app)

    r_404 = client.get("/api/v1/does-not-exist")
    assert r_404.status_code == 404
    assert r_404.headers["content-type"].startswith("application/problem+json")
    body = r_404.json()
    assert body["status"] == 404
    assert "request_id" in body

    # Validation error (invalid email + extra forbidden field)
    r_422 = client.post(
        "/api/v1/auth/password/forgot",
        json={"email": "not-an-email", "redirect_to": "https://evil.example"},
    )
    assert r_422.status_code == 422
    assert r_422.headers["content-type"].startswith("application/problem+json")
    assert r_422.json()["code"] == "VALIDATION_ERROR"
