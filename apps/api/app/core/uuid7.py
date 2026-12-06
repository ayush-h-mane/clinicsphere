"""Pure-Python RFC 9562 monotonic UUIDv7 generator (ADR-13 — PostgreSQL 16 compatible).

PostgreSQL 16 does not provide native uuidv7(). All application-inserted primary keys
use this RFC 9562 Section 5.7 monotonic UUIDv7 generator stored in standard PostgreSQL
UUID columns, while DB-trigger-inserted audit rows use PG 16 native gen_random_uuid().
"""

from __future__ import annotations

import secrets
import threading
import time
import uuid

_LOCK = threading.Lock()
_LAST_TS_MS = -1
_LAST_SEQ = 0
_MAX_SEQ = 0xFFF  # 12-bit rand_a sub-millisecond monotonic counter


def generate_uuid7() -> uuid.UUID:
    """Generate a cryptographically random, strictly monotonic RFC 9562 UUIDv7."""
    global _LAST_TS_MS, _LAST_SEQ

    with _LOCK:
        now_ms = time.time_ns() // 1_000_000
        if now_ms > _LAST_TS_MS:
            _LAST_TS_MS = now_ms
            # Seed 12-bit counter with random upper bits (leaving headroom for bursts)
            _LAST_SEQ = secrets.randbits(10)
        else:
            # Same millisecond or slight clock regression: increment monotonically
            _LAST_SEQ += 1
            if _LAST_SEQ > _MAX_SEQ:
                _LAST_TS_MS += 1
                _LAST_SEQ = 0

        ts_ms = _LAST_TS_MS & 0xFFFFFFFFFFFF
        rand_a = _LAST_SEQ & 0xFFF

    rand_b = secrets.randbits(62)

    # Assemble 128-bit integer per RFC 9562 Section 5.7:
    # [48-bit unix_ts_ms][4-bit ver=0x7][12-bit rand_a][2-bit var=0b10][62-bit rand_b]
    value = (ts_ms << 80) | (0x7 << 76) | (rand_a << 64) | (0b10 << 62) | rand_b
    return uuid.UUID(int=value)
