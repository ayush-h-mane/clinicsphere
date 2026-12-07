"""Phase 2 Core — clinics, clinic_memberships, RBAC catalog (5 roles, 74 perms),
composite FKs (including ADR-03 user_security_settings -> clinic_memberships), and FORCE RLS.

Revision ID: 0002_phase2_clinics_rbac
Revises: 0001_phase1_domain_a
Create Date: 2026-12-07
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op
from app.modules.rbac.catalog import CANONICAL_PERMISSIONS, CANONICAL_ROLES, ROLES_BY_CODE

revision = "0002_phase2_clinics_rbac"
down_revision = "0001_phase1_domain_a"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Domain B Core: `clinics` & `clinic_memberships`
    op.create_table(
        "clinics",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("slug", sa.String(length=80), nullable=False, unique=True),
        sa.Column("clinic_code", sa.String(length=12), nullable=False, unique=True),
        sa.Column("name", sa.String(length=180), nullable=False),
        sa.Column("legal_name", sa.String(length=200), nullable=True),
        sa.Column("registration_number", sa.String(length=80), nullable=True),
        sa.Column("hfr_id", sa.String(length=50), nullable=True),
        sa.Column("gstin", sa.String(length=20), nullable=True),
        sa.Column("phone", sa.String(length=20), nullable=False),
        sa.Column("email", postgresql.CITEXT(), nullable=False),
        sa.Column("address_line1", sa.String(length=200), nullable=False),
        sa.Column("address_line2", sa.String(length=200), nullable=True),
        sa.Column("city", sa.String(length=80), nullable=False),
        sa.Column(
            "state", sa.String(length=80), nullable=False, server_default=sa.text("'Karnataka'")
        ),
        sa.Column("pincode", sa.String(length=12), nullable=False),
        sa.Column(
            "timezone",
            sa.String(length=50),
            nullable=False,
            server_default=sa.text("'Asia/Kolkata'"),
        ),
        sa.Column(
            "default_locale", sa.String(length=10), nullable=False, server_default=sa.text("'en'")
        ),
        sa.Column("logo_storage_path", sa.Text(), nullable=True),
        sa.Column(
            "status",
            sa.String(length=30),
            nullable=False,
            server_default=sa.text("'pending_verification'"),
        ),
        sa.Column("status_reason", sa.Text(), nullable=True),
        sa.Column("dpa_accepted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("dpa_version", sa.String(length=20), nullable=True),
        sa.Column(
            "dpa_accepted_by_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column(
            "approved_by_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            "status IN ('pending_verification', 'active', 'suspended', 'deactivated', 'rejected')",
            name="ck_clinics_status",
        ),
        sa.CheckConstraint("default_locale IN ('en', 'kn')", name="ck_clinics_locale"),
    )
    op.create_index("idx_clinics_status", "clinics", ["status"])
    op.create_index("idx_clinics_created", "clinics", [sa.text("created_at DESC")])

    op.create_table(
        "clinic_memberships",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "clinic_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("clinics.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "status", sa.String(length=20), nullable=False, server_default=sa.text("'active'")
        ),
        sa.Column("auth_version", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("access_revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "invited_by_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column(
            "joined_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("suspended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "suspended_by_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column("suspension_reason", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            "status IN ('active', 'suspended', 'revoked')",
            name="ck_clinic_memberships_status",
        ),
        sa.CheckConstraint("auth_version >= 1", name="ck_clinic_memberships_auth_version"),
        sa.UniqueConstraint("clinic_id", "id", name="uq_clinic_memberships_clinic_id"),
        sa.UniqueConstraint("clinic_id", "user_id", name="uq_clinic_memberships_clinic_user"),
    )
    op.create_index("idx_memberships_user_active", "clinic_memberships", ["user_id", "status"])
    op.create_index("idx_memberships_clinic_status", "clinic_memberships", ["clinic_id", "status"])

    # Owner-modified ADR-03 composite FK on Phase 1 `user_security_settings`:
    # PostgreSQL default MATCH SIMPLE allows `active_clinic_id IS NULL`, while any non-NULL
    # `active_clinic_id` MUST match an existing `(clinic_id, user_id)` in `clinic_memberships`!
    op.create_foreign_key(
        "fk_user_security_active_clinic_membership",
        "user_security_settings",
        "clinic_memberships",
        ["active_clinic_id", "user_id"],
        ["clinic_id", "user_id"],
        ondelete="RESTRICT",
    )

    # 2. Domain C: `roles`, `permissions`, `role_permissions`, `membership_roles`
    roles_table = op.create_table(
        "roles",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("code", sa.String(length=40), nullable=False, unique=True),
        sa.Column("name_en", sa.String(length=80), nullable=False),
        sa.Column("name_kn", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("is_system", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("requires_mfa", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column(
            "is_clinical_role", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )

    permissions_table = op.create_table(
        "permissions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("code", sa.String(length=80), nullable=False, unique=True),
        sa.Column("domain", sa.String(length=40), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column(
            "is_sensitive_phi", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("idx_permissions_domain", "permissions", ["domain"])

    role_permissions_table = op.create_table(
        "role_permissions",
        sa.Column(
            "role_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("roles.id", ondelete="RESTRICT"),
            primary_key=True,
            nullable=False,
        ),
        sa.Column(
            "permission_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("permissions.id", ondelete="RESTRICT"),
            primary_key=True,
            nullable=False,
        ),
    )
    op.create_index("idx_role_perms_perm", "role_permissions", ["permission_id"])

    op.create_table(
        "membership_roles",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("clinic_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("membership_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "role_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("roles.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "assigned_by_user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column(
            "assigned_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(
            ["clinic_id", "membership_id"],
            ["clinic_memberships.clinic_id", "clinic_memberships.id"],
            ondelete="RESTRICT",
            name="fk_membership_roles_clinic_membership",
        ),
        sa.UniqueConstraint("membership_id", "role_id", name="uq_membership_roles_mem_role"),
    )
    op.create_index("idx_mem_roles_clinic_mem", "membership_roles", ["clinic_id", "membership_id"])
    op.create_index("idx_mem_roles_role", "membership_roles", ["clinic_id", "role_id"])

    # 3. Deterministic Seed of Canonical 5 System Roles & 74 Permissions (CS-VAL-002)
    op.bulk_insert(
        roles_table,
        [
            {
                "id": r.id,
                "code": r.code,
                "name_en": r.name_en,
                "name_kn": r.name_kn,
                "description": r.description,
                "is_system": True,
                "requires_mfa": r.requires_mfa,
                "is_clinical_role": r.is_clinical_role,
            }
            for r in CANONICAL_ROLES
        ],
    )
    op.bulk_insert(
        permissions_table,
        [
            {
                "id": p.id,
                "code": p.code,
                "domain": p.domain,
                "description": p.description,
                "is_sensitive_phi": p.is_sensitive_phi,
            }
            for p in CANONICAL_PERMISSIONS
        ],
    )
    op.bulk_insert(
        role_permissions_table,
        [
            {"role_id": ROLES_BY_CODE[role_code].id, "permission_id": p.id}
            for p in CANONICAL_PERMISSIONS
            for role_code in p.clinic_roles
        ],
    )

    # 4. Least-Privilege Grants (individual statements for asyncpg!)
    op.execute(
        "REVOKE ALL ON TABLE clinics, clinic_memberships, roles, permissions,"
        " role_permissions, membership_roles FROM PUBLIC"
    )
    op.execute(
        "REVOKE ALL ON TABLE clinics, clinic_memberships, roles, permissions,"
        " role_permissions, membership_roles FROM anon, authenticated"
    )
    # clinics & clinic_memberships: SELECT, INSERT, UPDATE only (NO DELETE!)
    op.execute("GRANT SELECT, INSERT, UPDATE ON TABLE clinics TO clinicsphere_app")
    op.execute("GRANT SELECT, INSERT, UPDATE ON TABLE clinic_memberships TO clinicsphere_app")
    # membership_roles: SELECT, INSERT, DELETE allowed for role reassignment (CS-VAL-003 Sec. 2.1)
    op.execute("GRANT SELECT, INSERT, DELETE ON TABLE membership_roles TO clinicsphere_app")
    # System RBAC reference tables: read-only to clinicsphere_app (DDL/migrator writes only!)
    op.execute("GRANT SELECT ON TABLE roles, permissions, role_permissions TO clinicsphere_app")
    # Worker minimal clinic metadata read (Phase 9+ notification formatting)
    op.execute(
        "GRANT SELECT (id, name, timezone, default_locale, status) ON TABLE clinics"
        " TO clinicsphere_worker"
    )

    # 5. ENABLE + FORCE ROW LEVEL SECURITY on all 6 Phase 2 tables
    op.execute("ALTER TABLE clinics ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE clinics FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE clinic_memberships ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE clinic_memberships FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE roles ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE roles FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE permissions ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE permissions FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE role_permissions ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE role_permissions FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE membership_roles ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE membership_roles FORCE ROW LEVEL SECURITY")

    # 6. Fail-Closed RLS Policies (individual statements for asyncpg)
    # System RBAC catalog (read-only under valid authenticated contours)
    op.execute(
        """
        CREATE POLICY roles_authenticated_select ON roles
            FOR SELECT
            USING (
                current_setting('app.request_contour', true)
                    IN ('auth_discovery', 'tenant_staff', 'patient_portal', 'platform_admin')
            )
        """
    )
    op.execute(
        """
        CREATE POLICY permissions_authenticated_select ON permissions
            FOR SELECT
            USING (
                current_setting('app.request_contour', true)
                    IN ('auth_discovery', 'tenant_staff', 'patient_portal', 'platform_admin')
            )
        """
    )
    op.execute(
        """
        CREATE POLICY role_permissions_authenticated_select ON role_permissions
            FOR SELECT
            USING (
                current_setting('app.request_contour', true)
                    IN ('auth_discovery', 'tenant_staff', 'patient_portal', 'platform_admin')
            )
        """
    )

    # `clinic_memberships` policies (checked BEFORE clinics to keep dependency acyclic!)
    op.execute(
        """
        CREATE POLICY clinic_memberships_auth_discovery_select ON clinic_memberships
            FOR SELECT
            USING (
                current_setting('app.request_contour', true) = 'auth_discovery'
                AND user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            )
        """
    )
    op.execute(
        """
        CREATE POLICY clinic_memberships_tenant_staff_select ON clinic_memberships
            FOR SELECT
            USING (
                current_setting('app.request_contour', true) = 'tenant_staff'
                AND clinic_id = NULLIF(current_setting('app.current_clinic_id', true), '')::uuid
            )
        """
    )
    op.execute(
        """
        CREATE POLICY clinic_memberships_tenant_admin_insert ON clinic_memberships
            FOR INSERT
            WITH CHECK (
                current_setting('app.request_contour', true) = 'tenant_staff'
                AND clinic_id = NULLIF(current_setting('app.current_clinic_id', true), '')::uuid
                AND string_to_array(current_setting('app.current_roles', true), ',')
                    && ARRAY['clinic_owner', 'clinic_admin']
            )
        """
    )
    op.execute(
        """
        CREATE POLICY clinic_memberships_tenant_admin_update ON clinic_memberships
            FOR UPDATE
            USING (
                current_setting('app.request_contour', true) = 'tenant_staff'
                AND clinic_id = NULLIF(current_setting('app.current_clinic_id', true), '')::uuid
                AND string_to_array(current_setting('app.current_roles', true), ',')
                    && ARRAY['clinic_owner', 'clinic_admin']
            )
            WITH CHECK (
                current_setting('app.request_contour', true) = 'tenant_staff'
                AND clinic_id = NULLIF(current_setting('app.current_clinic_id', true), '')::uuid
                AND string_to_array(current_setting('app.current_roles', true), ',')
                    && ARRAY['clinic_owner', 'clinic_admin']
            )
        """
    )
    op.execute(
        """
        CREATE POLICY clinic_memberships_platform_admin_select ON clinic_memberships
            FOR SELECT
            USING (current_setting('app.request_contour', true) = 'platform_admin')
        """
    )

    # `clinics` policies
    op.execute(
        """
        CREATE POLICY clinics_auth_discovery_select ON clinics
            FOR SELECT
            USING (
                current_setting('app.request_contour', true) = 'auth_discovery'
                AND EXISTS (
                    SELECT 1 FROM clinic_memberships cm
                    WHERE cm.clinic_id = clinics.id
                      AND cm.user_id = NULLIF(
                          current_setting('app.current_user_id', true), ''
                      )::uuid
                )
            )
        """
    )
    op.execute(
        """
        CREATE POLICY clinics_tenant_staff_select ON clinics
            FOR SELECT
            USING (
                current_setting('app.request_contour', true) = 'tenant_staff'
                AND id = NULLIF(current_setting('app.current_clinic_id', true), '')::uuid
            )
        """
    )
    op.execute(
        """
        CREATE POLICY clinics_tenant_owner_update ON clinics
            FOR UPDATE
            USING (
                current_setting('app.request_contour', true) = 'tenant_staff'
                AND id = NULLIF(current_setting('app.current_clinic_id', true), '')::uuid
                AND 'clinic_owner' = ANY(
                    string_to_array(current_setting('app.current_roles', true), ',')
                )
            )
            WITH CHECK (
                current_setting('app.request_contour', true) = 'tenant_staff'
                AND id = NULLIF(current_setting('app.current_clinic_id', true), '')::uuid
                AND 'clinic_owner' = ANY(
                    string_to_array(current_setting('app.current_roles', true), ',')
                )
            )
        """
    )
    op.execute(
        """
        CREATE POLICY clinics_platform_admin_all ON clinics
            FOR ALL
            USING (current_setting('app.request_contour', true) = 'platform_admin')
            WITH CHECK (current_setting('app.request_contour', true) = 'platform_admin')
        """
    )

    # `membership_roles` policies
    op.execute(
        """
        CREATE POLICY membership_roles_auth_discovery_select ON membership_roles
            FOR SELECT
            USING (
                current_setting('app.request_contour', true) = 'auth_discovery'
                AND EXISTS (
                    SELECT 1 FROM clinic_memberships cm
                    WHERE cm.clinic_id = membership_roles.clinic_id
                      AND cm.id = membership_roles.membership_id
                      AND cm.user_id = NULLIF(
                          current_setting('app.current_user_id', true), ''
                      )::uuid
                )
            )
        """
    )
    op.execute(
        """
        CREATE POLICY membership_roles_tenant_staff_select ON membership_roles
            FOR SELECT
            USING (
                current_setting('app.request_contour', true) = 'tenant_staff'
                AND clinic_id = NULLIF(current_setting('app.current_clinic_id', true), '')::uuid
            )
        """
    )
    op.execute(
        """
        CREATE POLICY membership_roles_tenant_admin_insert ON membership_roles
            FOR INSERT
            WITH CHECK (
                current_setting('app.request_contour', true) = 'tenant_staff'
                AND clinic_id = NULLIF(current_setting('app.current_clinic_id', true), '')::uuid
                AND string_to_array(current_setting('app.current_roles', true), ',')
                    && ARRAY['clinic_owner', 'clinic_admin']
            )
        """
    )
    op.execute(
        """
        CREATE POLICY membership_roles_tenant_admin_delete ON membership_roles
            FOR DELETE
            USING (
                current_setting('app.request_contour', true) = 'tenant_staff'
                AND clinic_id = NULLIF(current_setting('app.current_clinic_id', true), '')::uuid
                AND string_to_array(current_setting('app.current_roles', true), ',')
                    && ARRAY['clinic_owner', 'clinic_admin']
            )
        """
    )
    op.execute(
        """
        CREATE POLICY membership_roles_platform_admin_select ON membership_roles
            FOR SELECT
            USING (current_setting('app.request_contour', true) = 'platform_admin')
        """
    )

    # Co-clinic member minimal SELECT policies on Phase 1 `users` & `user_profiles`
    # (CS-VAL-003 Sec. 7 A1/A2 — strictly scoped to `app.current_clinic_id`!)
    op.execute(
        """
        CREATE POLICY users_tenant_staff_co_member_select ON users
            FOR SELECT
            USING (
                current_setting('app.request_contour', true) = 'tenant_staff'
                AND EXISTS (
                    SELECT 1 FROM clinic_memberships cm
                    WHERE cm.clinic_id = NULLIF(
                        current_setting('app.current_clinic_id', true), ''
                    )::uuid
                      AND cm.user_id = users.id
                )
            )
        """
    )
    op.execute(
        """
        CREATE POLICY user_profiles_tenant_staff_co_member_select ON user_profiles
            FOR SELECT
            USING (
                current_setting('app.request_contour', true) = 'tenant_staff'
                AND EXISTS (
                    SELECT 1 FROM clinic_memberships cm
                    WHERE cm.clinic_id = NULLIF(
                        current_setting('app.current_clinic_id', true), ''
                    )::uuid
                      AND cm.user_id = user_profiles.user_id
                )
            )
        """
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS user_profiles_tenant_staff_co_member_select ON user_profiles")
    op.execute("DROP POLICY IF EXISTS users_tenant_staff_co_member_select ON users")
    op.execute("DROP POLICY IF EXISTS clinics_auth_discovery_select ON clinics")
    op.execute(
        "DROP POLICY IF EXISTS membership_roles_auth_discovery_select ON membership_roles"
    )
    op.drop_constraint(
        "fk_user_security_active_clinic_membership",
        "user_security_settings",
        type_="foreignkey",
    )
    op.drop_table("membership_roles")
    op.drop_table("role_permissions")
    op.drop_table("permissions")
    op.drop_table("roles")
    op.drop_table("clinic_memberships")
    op.drop_table("clinics")
