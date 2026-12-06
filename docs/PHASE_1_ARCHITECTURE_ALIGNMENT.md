# Phase 1 Architecture Alignment & Verification Boundary

This note documents how the Phase 1 foundation in `ayush-h-mane/clinicsphere` aligns with the owner-approved architecture reference (`CLINICSPHERE_API_CATALOGUE.zip`, 33 documents) and explicitly records the hardened owner-modified `ADR-03` design and local-vs-CI-vs-staging verification boundaries.

## 1. Reconciliation of Owner-Modified `ADR-03` (Single Active Clinic Across All Devices)

### Owner-Approved Requirement (Overrides Conflicting Baseline V2 Text)
> A user may belong to multiple clinics, but can have **only one active clinic across all devices and browsers**. Switching clinics invalidates the previous clinic's sessions immediately.

### Why Timestamp-Only (`jwt.iat < active_clinic_switched_at`) Is Insufficient
1. **Second-Level `iat` Collision:** Standard JWT `iat` (RFC 7519 `NumericDate`) has integer-second precision. Tokens minted before and after a switch in the same second compare equal (`iat == switched_at`), allowing pre-switch sessions or `A -> B -> A` replayed Clinic A tokens to survive.
2. **Real Supabase Auth (GoTrue) Behavior:** Verified GoTrue behavior issues stateless `RS256`/`ES256` Access JWTs and revokes refresh sessions via `POST /auth/v1/logout?scope=others|global|local`, but **cannot** retroactively revoke already-issued Access JWTs prior to `exp`.
3. **Version Must Be Cryptographically Bound & Checked:** Incrementing `active_clinic_session_version` in PostgreSQL is not enforcement unless every protected request presents a tamper-proof binding carrying that version and FastAPI rejects any mismatch.
4. **Concurrency & Mid-Switch Membership Races:** Concurrent switches (`A -> B` and `A -> C`) or a clinic membership suspension during the switch must serialize atomically and fail closed without split-brain state.

### Hardened Phase 1 Implementation
- **`user_security_settings` Columns Added in Migration `0001`:**
  - `active_clinic_id UUID NULL` *(Phase 2 Migration `0002` attaches composite FK `(active_clinic_id, user_id) -> clinic_memberships(clinic_id, user_id) ON DELETE RESTRICT` once Domain B exists.)*
  - `active_clinic_session_version BIGINT NOT NULL DEFAULT 0` *(Authoritative monotonic version checked on EVERY protected request.)*
  - `active_clinic_switched_at TIMESTAMPTZ NULL` *(Audit/observability timestamp ONLY — never relied upon for sub-second security enforcement.)*
- **Access-Token-Bound Clinic Session Binding (`X-Clinic-Session`):**
  - On every `login`, `refresh`, `mfa/verify`, `password/change`, and `active-clinic` switch, FastAPI signs a compact server-only HMAC-SHA256 binding token (`SessionBindingManager`, strictly separate from Supabase's asymmetric `RS256`/`ES256` JWKS verifier) carrying:
    - `sub` (`user_id`), `ath` (`SHA-256(raw_access_token)` preventing token/binding swapping), `cid` (`active_clinic_id`), `ver` (`active_clinic_session_version`), `jti` (UUIDv7), `iat_us` (microsecond UTC issuance timestamp), and `exp`.
  - Browser holds BOTH `access_token` and `session_binding_token` strictly in RAM (`apps/web/src/lib/authMemory.ts`, zero browser storage) and attaches `Authorization: Bearer <jwt>` + `X-Clinic-Session: <binding>` on every protected call.
- **Request-Time Enforcement on EVERY Protected Request (`get_current_principal`) & Clinic Routes (`require_active_clinic_access`):**
  - Verifies GoTrue JWT asymmetrically via JWKS + verifies `X-Clinic-Session` HMAC signature, `sub`, and `ath == sha256(raw_access_token)` (missing/forged/swapped binding -> `401`).
  - Checks `users.status == 'active'` (`403 ACCOUNT_INACTIVE`).
  - Checks `NEG-04B` global revocation using microsecond-precision `binding.issued_at <= sessions_revoked_before` (`401 SESSION_REVOKED`).
  - Checks `binding.clinic_session_version == user_security_settings.active_clinic_session_version` AND `binding.clinic_id == user_security_settings.active_clinic_id` on **every** protected request (`401 SESSION_SUPERSEDED_BY_CLINIC_SWITCH`).
  - On `/api/v1/clinics/{clinic_id}/*`, additionally verifies `aal2` when MFA is enforced (`NEG-17`), `active_clinic_id == path clinic_id` (`403 ACTIVE_CLINIC_MISMATCH`), and live active clinic membership (`403 CLINIC_MEMBERSHIP_REQUIRED`).
- **Atomic Clinic-Switch Endpoint (`POST /api/v1/auth/active-clinic`):**
  1. Requires `Origin` allow-list, valid `(access_token, X-Clinic-Session)`, `aal2` if MFA enforced, and a valid `HttpOnly` refresh cookie before mutating state.
  2. Executes ONE atomic locked DB transaction (`SELECT ... FOR UPDATE` on `user_security_settings`) that verifies `users.status == 'active'`, re-checks live clinic membership inside the lock, and performs Compare-And-Swap (`active_clinic_session_version == binding.clinic_session_version`). Concurrent losing switches fail cleanly with **`409 CONCURRENT_CLINIC_SWITCH`** without touching GoTrue.
  3. **Selecting the already-active clinic (`A -> A`):** Idempotent no-op after re-verifying active membership (`switched: false`, `other_sessions_revoked: false`, no version bump or GoTrue churn). Suspended membership still fails closed (`403 CLINIC_MEMBERSHIP_REQUIRED`), and stale superseded sessions still fail `401`.
  4. **Actual clinic switch (`A -> B` or `None -> A`):** Commits `active_clinic_id = target`, increments `active_clinic_session_version` (immediately invalidating every pre-switch session even in the same millisecond), calls GoTrue `POST /auth/v1/logout?scope=others` (revoking other devices' refresh sessions) + rotates the switching device's refresh token, then runs a **post-GoTrue locked verification** before minting the new `X-Clinic-Session` binding. If target membership was suspended mid-switch, persists fail-closed `active_clinic_id = NULL` + version bump, clears the refresh cookie, and returns `403 CLINIC_MEMBERSHIP_REQUIRED` without touching global `sessions_revoked_before` (`NEG-05` preserved).
  5. Frontend broadcasts `{ type: "CLINIC_SWITCH", issuedAt, senderTabId, activeClinicVersion }` over same-origin `BroadcastChannel('clinicsphere:security-events')` (strict Zod zero-PHI schema) to cancel in-flight queries and wipe sibling tabs immediately.

## 2. Verification Boundary: Local vs. CI vs. Future Staging

| Check Category | Runs Locally (Windows, No Docker/PG16)? | Runs in GitHub Actions CI (`ci.yml`)? | Requires Live Staging Infrastructure? |
|---|---|---|---|
| Python RFC 9562 UUIDv7, RFC 7807 errors, `X-Request-Id`, `Cache-Control: no-store` | **YES** | **YES** | No |
| CI AST raw-SQL (`f-string` / concat `text()`) ban & frontend `service_role` leak scan | **YES** | **YES** | No |
| Trusted-proxy spoofed `CF-Connecting-IP`/`X-Forwarded-For`/`X-Verified-Client-IP` tests & prod secret guards | **YES** | **YES** | Live tunnel probe in Staging |
| Multi-worker SQLite WAL rate limiter (`#31 -> 429`, boundary rollover, dual auth windows, checkpoint starvation, `SQLITE_FULL`, IP-spray zero-eviction, degraded fallback) | **YES** | **YES** | `B-RL-01` 200 req/s soak on target VPS |
| FastAPI Auth Proxy contract, `X-Clinic-Session` version binding, same-second rapid switches, `A -> B -> A` replay, idempotent `A -> A`, concurrent CAS, mid-switch suspension | **YES** *(proves FastAPI + repo enforcement with mocked GoTrue; NOT proof of live GoTrue runtime)* | **YES** (unit + PG 16 integration) | Live Supabase GoTrue `/auth/v1/*` Staging test |
| Frontend TypeScript strict check, Vite build, Vitest (`BroadcastChannel`, zero-PHI RAM storage, reconnect stagger, `4xx` zero-retry) | **YES** | **YES** | 2-tab Playwright & physical Android QA later |
| Real PostgreSQL 16 Alembic up/down migrations, 4 DB roles (`NOBYPASSRLS`), `FORCE RLS` `auth_discovery`, `NEG-19` PostgREST revoke | **NO (Docker/PG16 not installed locally)** | **YES (`postgres:16` service)** | Staging Supabase PG 16 |
| `clinicsphere_readonly_backup` (`BYPASSRLS`, `pg_dump --no-large-objects`, Session Pooler port 5432) | **NO** | **NO** | **YES (Mandatory Phase 1 Staging Gate)** |
| Live Cloudflare Tunnel (`tunnel_net`), live Cloudflare Free WAF rule verification | **NO** | **NO** | **YES (Phase 1 Staging Gate)** |
