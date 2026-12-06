-- =============================================================================
-- ClinicSphere Phase 1 — Local Dev & CI PostgreSQL 16 Role & Extension Init
-- =============================================================================
-- WARNING: Placeholder passwords below are STRICTLY for local Docker / GitHub
-- Actions CI synthetic test databases. NEVER reuse in Staging or Production!
-- =============================================================================

-- 1. Required PostgreSQL 16 extensions
CREATE EXTENSION IF NOT EXISTS btree_gist;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS citext;

-- 2. Simulated Supabase PostgREST roles for local/CI NEG-19 verification
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        CREATE ROLE anon LOGIN PASSWORD 'dev_anon_change_me' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        CREATE ROLE authenticated LOGIN PASSWORD 'dev_authenticated_change_me' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
END
$$;

-- 3. Four Least-Privilege ClinicSphere Roles (ADR-05)
DO $$
BEGIN
    -- Role 1: Schema owner & Alembic DDL runner ONLY (never used by API runtime)
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'clinicsphere_migrator') THEN
        CREATE ROLE clinicsphere_migrator LOGIN PASSWORD 'dev_migrator_change_me'
            NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;

    -- Role 2: FastAPI runtime API workers (strictly NOBYPASSRLS)
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'clinicsphere_app') THEN
        CREATE ROLE clinicsphere_app LOGIN PASSWORD 'dev_app_change_me'
            NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;

    -- Role 3: Phase 9+ async outbox worker (strictly NOBYPASSRLS, zero clinical SELECT)
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'clinicsphere_worker') THEN
        CREATE ROLE clinicsphere_worker LOGIN PASSWORD 'dev_worker_change_me'
            NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;

    -- Role 4: Isolated off-site encrypted pg_dump --no-large-objects role
    -- (Read-only BYPASSRLS; live Supabase feasibility tested in Staging Phase 1)
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'clinicsphere_readonly_backup') THEN
        CREATE ROLE clinicsphere_readonly_backup LOGIN PASSWORD 'dev_backup_change_me'
            NOSUPERUSER BYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
END
$$;

-- 4. Role-level safety timeouts & read-only enforcement
ALTER ROLE clinicsphere_app SET statement_timeout = '10s';
ALTER ROLE clinicsphere_app SET idle_in_transaction_session_timeout = '15s';
ALTER ROLE clinicsphere_app SET lock_timeout = '3s';

ALTER ROLE clinicsphere_worker SET statement_timeout = '30s';
ALTER ROLE clinicsphere_worker SET idle_in_transaction_session_timeout = '15s';
ALTER ROLE clinicsphere_worker SET lock_timeout = '3s';

GRANT pg_read_all_data TO clinicsphere_readonly_backup;
ALTER ROLE clinicsphere_readonly_backup SET default_transaction_read_only = ON;

-- 5. Lock down public schema against direct PostgREST / untrusted role access (NEG-19)
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM anon;
REVOKE ALL ON SCHEMA public FROM authenticated;

GRANT ALL ON SCHEMA public TO clinicsphere_migrator;
GRANT USAGE ON SCHEMA public TO clinicsphere_app;
GRANT USAGE ON SCHEMA public TO clinicsphere_worker;
GRANT USAGE ON SCHEMA public TO clinicsphere_readonly_backup;
