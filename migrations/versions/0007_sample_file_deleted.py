"""Record when a sample's APK file was deleted after its check (results are kept)."""

import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("samples", sa.Column("file_deleted_at", sa.DateTime(timezone=True), nullable=True))


def downgrade():
    op.drop_column("samples", "file_deleted_at")
