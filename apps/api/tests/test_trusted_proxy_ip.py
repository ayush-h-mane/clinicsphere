"""Tests for Trusted Proxy Client-IP extraction & production security invariants (CLOSURE-F1)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.core.middleware import extract_trusted_client_ip


def _fake_request(peer_ip: str, headers: dict[str, str]):
    return SimpleNamespace(
        client=SimpleNamespace(host=peer_ip),
        headers={k: v for k, v in headers.items()},
    )


def test_untrusted_peer_cannot_spoof_client_ip_headers() -> None:
    cfg = Settings(trusted_proxy_ips="172.30.20.2")
    req = _fake_request(
        "198.51.100.77",
        {
            "X-Verified-Client-IP": "1.2.3.4",
            "CF-Connecting-IP": "5.6.7.8",
            "X-Forwarded-For": "9.9.9.9",
            "X-Real-IP": "8.8.8.8",
        },
    )
    assert extract_trusted_client_ip(req, cfg) == "198.51.100.77"


def test_trusted_caddy_peer_uses_verified_client_ip_only() -> None:
    cfg = Settings(trusted_proxy_ips="172.30.20.2")
    req = _fake_request(
        "172.30.20.2",
        {
            "X-Verified-Client-IP": "203.0.113.42",
            "CF-Connecting-IP": "198.51.100.1",
            "X-Forwarded-For": "198.51.100.2",
        },
    )
    assert extract_trusted_client_ip(req, cfg) == "203.0.113.42"


def test_trusted_peer_with_invalid_header_falls_back_to_peer_ip() -> None:
    cfg = Settings(trusted_proxy_ips="172.30.20.2")
    req = _fake_request("172.30.20.2", {"X-Verified-Client-IP": "not-an-ip; DROP TABLE"})
    assert extract_trusted_client_ip(req, cfg) == "172.30.20.2"


def test_settings_rejects_wildcard_proxy_and_insecure_prod_flags() -> None:
    with pytest.raises(ValidationError):
        Settings(trusted_proxy_ips="*")

    https_reset = "https://app.clinicsphere.in/auth/reset-callback"
    strong_binding = "prod_random_32_byte_session_binding_secret_value_abc123"
    with pytest.raises(ValidationError):
        Settings(
            app_env="production",
            refresh_cookie_secure=False,
            password_reset_redirect_url=https_reset,
            session_binding_secret=strong_binding,
        )

    with pytest.raises(ValidationError):
        Settings(
            app_env="staging",
            refresh_cookie_secure=True,
            password_reset_redirect_url="http://insecure.example/reset",  # noqa: S106
            session_binding_secret=strong_binding,
        )

    # Production MUST reject default/short session_binding_secret
    with pytest.raises(ValidationError):
        Settings(
            app_env="production",
            refresh_cookie_secure=True,
            password_reset_redirect_url=https_reset,
            session_binding_secret="short_secret",  # noqa: S106
        )
