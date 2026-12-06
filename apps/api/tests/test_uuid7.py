"""Tests for pure-Python RFC 9562 monotonic UUIDv7 generator (ADR-13)."""

from __future__ import annotations

import uuid

from app.core.uuid7 import generate_uuid7


def test_uuid7_rfc9562_version_and_variant() -> None:
    generated = [generate_uuid7() for _ in range(100)]
    for u in generated:
        assert isinstance(u, uuid.UUID)
        assert u.version == 7
        assert u.variant == uuid.RFC_4122


def test_uuid7_strict_monotonicity_under_burst() -> None:
    burst = [generate_uuid7() for _ in range(5000)]
    assert len(set(burst)) == 5000
    for prev, curr in zip(burst, burst[1:], strict=False):
        assert curr.int > prev.int
