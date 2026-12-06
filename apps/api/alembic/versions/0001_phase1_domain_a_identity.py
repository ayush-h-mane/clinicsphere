"""Phase 1 Domain A — users, user_profiles, user_security_settings + FORCE RLS.

Revision ID: 0001_phase1_domain_a
Revises: None
Create Date: 2026-12-07
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0001_phase1_domain_a"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Domain A Tables (3 tables — Running Total: 3 / 63)
    op.create_table(
        "users",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("email", postgresql.CITEXT(), nullable=False, unique=True),
        sa.Column("phone", sa.String(length=20), nullable=True),
        sa.Column(
            "status", sa.String(length=20), nullable=False, server_default=sa.text("'active'")
        ),
        sa.Column(
            "is_platform_admin", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column("last_active_at", sa.DateTime(timezone=True), nullable=True),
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
            "status IN ('active', 'suspended', 'deactivated', 'anonymized')",
            name="ck_users_status",
        ),
    )
    op.create_index("idx_users_status", "users", ["status"])
    op.create_index(
        "idx_users_platform_admin",
        "users",
        ["is_platform_admin"],
        postgresql_where=sa.text("is_platform_admin = true"),
    )
    op.create_index(
        "uq_users_phone_not_null",
        "users",
        ["phone"],
        unique=True,
        postgresql_where=sa.text("phone IS NOT NULL"),
    )

    op.create_table(
        "user_profiles",
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            primary_key=True,
            nullable=False,
        ),
        sa.Column("full_name", sa.String(length=150), nullable=False),
        sa.Column(
            "preferred_locale",
            sa.String(length=10),
            nullable=False,
            server_default=sa.text("'en'"),
        ),
        sa.Column(
            "timezone",
            sa.String(length=50),
            nullable=False,
            server_default=sa.text("'Asia/Kolkata'"),
        ),
        sa.Column("avatar_storage_path", sa.Text(), nullable=True),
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
        sa.CheckConstraint("preferred_locale IN ('en', 'kn')", name="ck_user_profiles_locale"),
    )

    op.create_table(
        "user_security_settings",
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            primary_key=True,
            nullable=False,
        ),
        sa.Column(
            "mfa_enforced_by_role",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("mfa_last_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sessions_revoked_before", sa.DateTime(timezone=True), nullable=True),
        # Owner-modified ADR-03: single active clinic across all devices & browsers
        sa.Column("active_clinic_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "active_clinic_session_version",
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("active_clinic_switched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "idle_timeout_minutes",
            sa.SmallInteger(),
            nullable=False,
            server_default=sa.text("20"),
        ),
        sa.Column(
            "failed_unlock_attempts",
            sa.SmallInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(
            "idle_timeout_minutes BETWEEN 5 AND 120",
            name="ck_user_security_idle_timeout",
        ),
        sa.CheckConstraint(
            "failed_unlock_attempts >= 0",
            name="ck_user_security_failed_attempts",
        ),
        sa.CheckConstraint(
            "active_clinic_session_version >= 0",
            name="ck_user_security_active_clinic_ver",
        ),
    )

    # 2. Least-Privilege Table Grants (individual statements for asyncpg; NO DELETE granted!)
    op.execute("REVOKE ALL ON TABLE users, user_profiles, user_security_settings FROM PUBLIC")
    op.execute(
        "GRANT SELECT, INSERT, UPDATE ON TABLE users, user_profiles, user_security_settings"
        " TO clinicsphere_app"
    )
    op.execute("GRANT SELECT (id, email, status) ON TABLE users TO clinicsphere_worker")
    op.execute(
        "GRANT SELECT (user_id, full_name, preferred_locale) ON TABLE user_profiles"
        " TO clinicsphere_worker"
    )

    # 3. ENABLE + FORCE ROW LEVEL SECURITY (Fail-Closed NULLIF parsing!)
    op.execute("ALTER TABLE users ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE users FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE user_profiles ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE user_profiles FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE user_security_settings ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE user_security_settings FORCE ROW LEVEL SECURITY")

    # Fail-closed policies for Domain A (`auth_discovery`, `patient_portal`, `platform_admin`)
    op.execute(
        """
        CREATE POLICY users_self_select ON users
            FOR SELECT
            USING (
                current_setting('app.request_contour', true)
                    IN ('auth_discovery', 'tenant_staff', 'patient_portal')
                AND id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            )
        """
    )
    op.execute(
        """
        CREATE POLICY users_self_insert ON users
            FOR INSERT
            WITH CHECK (
                current_setting('app.request_contour', true)
                    IN ('auth_discovery', 'platform_admin')
                AND id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            )
        """
    )
    op.execute(
        """
        CREATE POLICY users_self_update ON users
            FOR UPDATE
            USING (
                current_setting('app.request_contour', true) = 'auth_discovery'
                AND id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            )
            WITH CHECK (
                current_setting('app.request_contour', true) = 'auth_discovery'
                AND id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            )
        """
    )
    op.execute(
        """
        CREATE POLICY users_platform_admin_all ON users
            FOR ALL
            USING (current_setting('app.request_contour', true) = 'platform_admin')
            WITH CHECK (current_setting('app.request_contour', true) = 'platform_admin')
        """
    )
    op.execute(
        """
        CREATE POLICY user_profiles_self_select ON user_profiles
            FOR SELECT
            USING (
                current_setting('app.request_contour', true)
                    IN ('auth_discovery', 'tenant_staff', 'patient_portal')
                AND user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            )
        """
    )
    op.execute(
        """
        CREATE POLICY user_profiles_self_write ON user_profiles
            FOR INSERT
            WITH CHECK (
                current_setting('app.request_contour', true)
                    IN ('auth_discovery', 'platform_admin')
                AND user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            )
        """
    )
    op.execute(
        """
        CREATE POLICY user_profiles_self_update ON user_profiles
            FOR UPDATE
            USING (
                current_setting('app.request_contour', true)
                    IN ('auth_discovery', 'tenant_staff', 'patient_portal')
                AND user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            )
            WITH CHECK (
                current_setting('app.request_contour', true)
                    IN ('auth_discovery', 'tenant_staff', 'patient_portal')
                AND user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            )
        """
    )
    op.execute(
        """
        CREATE POLICY user_profiles_platform_admin_select ON user_profiles
            FOR SELECT
            USING (current_setting('app.request_contour', true) = 'platform_admin')
        """
    )
    op.execute(
        """
        CREATE POLICY user_security_self_select ON user_security_settings
            FOR SELECT
            USING (
                current_setting('app.request_contour', true)
                    IN ('auth_discovery', 'patient_portal')
                AND user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            )
        """
    )
    op.execute(
        """
        CREATE POLICY user_security_self_insert ON user_security_settings
            FOR INSERT
            WITH CHECK (
                current_setting('app.request_contour', true)
                    IN ('auth_discovery', 'platform_admin')
                AND user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            )
        """
    )
    op.execute(
        """
        CREATE POLICY user_security_self_update ON user_security_settings
            FOR UPDATE
            USING (
                current_setting('app.request_contour', true) = 'auth_discovery'
                AND user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            )
            WITH CHECK (
                current_setting('app.request_contour', true) = 'auth_discovery'
                AND user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid
            )
        """
    )
    op.execute(
        """
        CREATE POLICY user_security_platform_admin_all ON user_security_settings
            FOR ALL
            USING (current_setting('app.request_contour', true) = 'platform_admin')
            WITH CHECK (current_setting('app.request_contour', true) = 'platform_admin')
        """
    )


def downgrade() -> None:
    op.drop_table("user_security_settings")
    op.drop_table("user_profiles")
    op.drop_table("users")
