"""Preserve the language chosen when an analysis starts."""

import sqlalchemy as sa
from alembic import op

revision = "0010"
down_revision = "0009"


def upgrade():
    op.add_column("analyses", sa.Column("language", sa.String(2), nullable=False, server_default="en"))


def downgrade():
    op.drop_column("analyses", "language")
