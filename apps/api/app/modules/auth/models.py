"""Domain A — Identity & Authentication ORM models (PostgreSQL 16 + Python UUIDv7).

Includes Owner-modified ADR-03 columns on `user_security_settings`
(`active_clinic_id`, `active_clinic_session_version`, `active_clinic_switched_at`)
enforcing single active clinic across all devices and browsers.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    SmallInteger,
    String,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import CITEXT
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db.base import Base
from app.core.uuid7 import generate_uuid7


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "status IN ('active', 'suspended', 'deactivated', 'anonymized')",
            name="ck_users_status",
        ),
        Index("idx_users_status", "status"),
        Index(
            "idx_users_platform_admin",
            "is_platform_admin",
            postgresql_where=text("is_platform_admin = true"),
        ),
        Index(
            "uq_users_phone_not_null",
            "phone",
            unique=True,
            postgresql_where=text("phone IS NOT NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=generate_uuid7
    )
    email: Mapped[str] = mapped_column(CITEXT(), nullable=False, unique=True)
    phone: Mapped[str | None] = mapped_column(String(20), nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, server_default=text("'active'"))
    is_platform_admin: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    last_active_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    profile: Mapped[UserProfile] = relationship(
        back_populates="user", uselist=False, lazy="raise"
    )
    security_settings: Mapped[UserSecuritySettings] = relationship(
        back_populates="user", uselist=False, lazy="raise"
    )


class UserProfile(Base):
    __tablename__ = "user_profiles"
    __table_args__ = (
        CheckConstraint("preferred_locale IN ('en', 'kn')", name="ck_user_profiles_locale"),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    full_name: Mapped[str] = mapped_column(String(150), nullable=False)
    preferred_locale: Mapped[str] = mapped_column(
        String(10), nullable=False, server_default=text("'en'")
    )
    timezone: Mapped[str] = mapped_column(
        String(50), nullable=False, server_default=text("'Asia/Kolkata'")
    )
    avatar_storage_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    user: Mapped[User] = relationship(back_populates="profile", lazy="raise")


class UserSecuritySettings(Base):
    __tablename__ = "user_security_settings"
    __table_args__ = (
        CheckConstraint(
            "idle_timeout_minutes BETWEEN 5 AND 120",
            name="ck_user_security_idle_timeout",
        ),
        CheckConstraint(
            "failed_unlock_attempts >= 0",
            name="ck_user_security_failed_attempts",
        ),
        CheckConstraint(
            "active_clinic_session_version >= 0",
            name="ck_user_security_active_clinic_ver",
        ),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    mfa_enforced_by_role: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    mfa_last_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # Global account-wide revocation watermark ONLY (logout-all, password reset, compromise, ban)
    sessions_revoked_before: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # Owner-modified ADR-03: account-wide single active clinic across all devices & browsers.
    # Phase 2 Migration 0002 attaches composite FK to clinic_memberships once Domain B exists.
    active_clinic_id: Mapped[uuid.UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), nullable=True
    )
    active_clinic_session_version: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text("0")
    )
    active_clinic_switched_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    idle_timeout_minutes: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default=text("20")
    )
    failed_unlock_attempts: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default=text("0")
    )
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    user: Mapped[User] = relationship(back_populates="security_settings", lazy="raise")
