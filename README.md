# ClinicSphere — Phase 1 Foundation

> **Status:** Early Phase 1 Foundation Only — **NOT staging-ready or production-ready.** Local development uses strictly synthetic non-PHI data. External infrastructure (Supabase, Cloudflare, VPS, DNS) is not provisioned by this repository.

ClinicSphere is a multi-tenant healthcare management SaaS platform built as a modular monolith:
- **Backend (`apps/api`):** Python 3.12+, FastAPI, SQLAlchemy 2.0 (async), Alembic, PostgreSQL 16 (shared schema + `FORCE ROW LEVEL SECURITY` + `NOBYPASSRLS`).
- **Frontend (`apps/web`):** React 19, TypeScript, Vite, TanStack Query (strictly in-memory RAM — zero persistent PHI/token storage), `i18next` (`en`/`kn`).
- **Local Infra Templates (`infra/docker`):** PostgreSQL 16 role/extension provisioning SQL, isolated container-network (`tunnel_net` + `app_net`) Compose template, and stock Caddy configuration examples (Path B Cloudflare Tunnel default & Path A Custom-Cert AOP fallback).

---

## Repository Structure

```text
apps/
  api/        # FastAPI modular monolith, Alembic PG16 migrations, SQLite WAL rate limiter, pytest suite
  web/        # React 19 + Vite + TS zero-PHI bilingual app shell, Vitest suite
infra/
  docker/     # Local Docker Compose, isolated-network Caddyfile examples, PG16 4-role init SQL
docs/
  PHASE_1_ARCHITECTURE_ALIGNMENT.md  # Modified ADR-03 reconciliation & local vs. CI verification matrix
.github/
  workflows/
    ci.yml    # GitHub Actions CI with real PostgreSQL 16 service container
```

---

## Quick Local Setup (Synthetic Data Only)

### 1. Backend (`apps/api`)
```powershell
cd apps\api
copy .env.example .env
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

# Run local unit, auth-proxy, rate-limiter WAL, trusted-proxy & AST SQLi tests:
pytest -m "not pg16"

# Start API locally (in-memory/mocked DB readiness unless a local PostgreSQL 16 URL is configured):
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 2. Frontend (`apps/web`)
```powershell
cd apps\web
copy .env.example .env
npm install

# Static security check (bans service_role & browser token persistence):
npm run security-check

# Type-check, unit tests, and production bundle check:
npm run typecheck
npm test
npm run build

# Start Vite dev server:
npm run dev
```

### 3. Real PostgreSQL 16 Migrations & RLS Tests (Docker / CI)
Local Docker and PostgreSQL 16 are required to run `tests/pg16/` locally; otherwise they execute automatically in `.github/workflows/ci.yml` against a real `postgres:16` service container:
```powershell
# With Docker installed:
docker compose -f infra/docker/docker-compose.local.yml up -d postgres
cd apps\api
alembic upgrade head
python scripts/seed_synthetic_dev.py
$env:PG16_TEST_DATABASE_URL="postgresql+asyncpg://clinicsphere_app:dev_app_change_me@127.0.0.1:5432/clinicsphere_dev"
$env:PG16_MIGRATOR_DATABASE_URL="postgresql+asyncpg://clinicsphere_migrator:dev_migrator_change_me@127.0.0.1:5432/clinicsphere_dev"
pytest -m pg16
```

---

## Security & Architecture Guardrails Implemented in Phase 1
- **Zero Secrets Committed:** `.env` files and private keys are gitignored; only `.env.example` placeholders exist.
- **No Browser PostgREST or `service_role`:** `infra/docker/postgres/01_roles_and_extensions.sql` revokes `public` schema access from `anon`/`authenticated`; `apps/web/scripts/check_no_secrets.mjs` fails CI if `service_role` or `localStorage` auth tokens appear in frontend source.
- **Owner-Modified `ADR-03` (Single Active Clinic Across All Devices):** Enforced via server-side `user_security_settings.active_clinic_id`, `active_clinic_switched_at`, `active_clinic_session_version`, `POST /api/v1/auth/active-clinic` (revoking other-device sessions via `scope=others` + immediate `jwt.iat` cutoff), and cross-tab `BroadcastChannel('clinicsphere:security-events')`.
- **Hardened Single-Container `32 MB` `tmpfs` SQLite WAL Fixed-Window Rate Limiter:** Atomic `BEGIN IMMEDIATE`, `busy_timeout=250`, monitored `wal_checkpoint(TRUNCATE)` `(busy, log, checkpointed)`, `16 MB`/`24 MB` thresholds, zero silent eviction of unexpired active counters (`CAPACITY_PROTECTED`), dual short+long Auth windows, exact fixed-window `Retry-After`, and explicit fail-closed (Auth/Public/Expensive) vs. non-authoritative degraded OPD fallback.
