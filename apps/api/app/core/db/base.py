"""SQLAlchemy 2.0 Declarative Base enforcing strict lazy='raise' N+1 discipline."""

from __future__ import annotations

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Base class for all ClinicSphere ORM models.

    Every relationship declared on subclasses MUST explicitly specify `lazy="raise"`
    (or `lazy="raise_on_sql"`) so hidden async N+1 lazy loads fail loudly in CI.
    """

    pass
