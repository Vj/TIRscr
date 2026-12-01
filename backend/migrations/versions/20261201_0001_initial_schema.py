"""Initial TIRscr v1.4.0 relational schema (10 tables).

Revision ID: 20261201_0001
Revises:
Create Date: 2026-12-01 00:00:00
"""
from __future__ import annotations

from alembic import op

from app.db.session import Base
from app.models import entities, evidence, job  # noqa: F401

revision = "20261201_0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)


def downgrade() -> None:
    bind = op.get_bind()
    Base.metadata.drop_all(bind=bind)