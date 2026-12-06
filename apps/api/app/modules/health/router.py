"""Unauthenticated infrastructure health endpoints (zero PHI, NOT REQUIRED audit)."""

from __future__ import annotations

from fastapi import APIRouter, Request, status
from fastapi.responses import JSONResponse

from app.core.db.session import check_database_readiness

router = APIRouter(prefix="/health", tags=["health"])


@router.get("/live")
async def health_live() -> dict[str, str]:
    """Process liveness probe."""
    return {"status": "ok"}


@router.get("/ready")
async def health_ready(request: Request) -> JSONResponse:
    """Database & rate-limiter readiness probe."""
    db_checker = getattr(request.app.state, "db_readiness_check", check_database_readiness)
    db_ok = await db_checker()
    rate_limiter = getattr(request.app.state, "rate_limiter", None)
    rl_ok = rate_limiter.probe_health() if rate_limiter is not None else True

    ready = db_ok and rl_ok
    payload = {
        "status": "ready" if ready else "degraded",
        "checks": {
            "database": "ok" if db_ok else "unavailable",
            "rate_limiter": "ok" if rl_ok else "degraded",
        },
    }
    return JSONResponse(
        status_code=status.HTTP_200_OK if ready else status.HTTP_503_SERVICE_UNAVAILABLE,
        content=payload,
    )
