"""Keep the APK files uploaded before automatic file deletion existed.

Samples uploaded until now (test and demonstration files) keep their file; the 24-hour
deletion (services/analysis/file_cleanup.py) applies to new uploads only.
"""

import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("samples", sa.Column("keep_file", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.execute("UPDATE samples SET keep_file = TRUE")


def downgrade():
    op.drop_column("samples", "keep_file")
