"""Persist explicit same-workspace sample comparison."""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    # Initial schema snapshot is fixed; existing installations gain this column here.
    op.add_column("investigations", sa.Column("compare_sample_id", sa.String(36), nullable=True))
    with op.batch_alter_table("investigations") as batch:
        batch.create_foreign_key("fk_investigation_compare", "samples", ["compare_sample_id"], ["id"])


def downgrade():
    with op.batch_alter_table("investigations") as batch:
        batch.drop_constraint("fk_investigation_compare", type_="foreignkey")
        batch.drop_column("compare_sample_id")
