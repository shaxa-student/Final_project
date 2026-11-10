"""Android broker jobs use UUIDs rather than desktop sandbox integer IDs."""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("sandbox_tasks") as batch:
        batch.alter_column(
            "remote_id", existing_type=sa.Integer(), type_=sa.String(64), postgresql_using="remote_id::text"
        )


def downgrade():
    # UUID jobs cannot be represented by the legacy integer field.
    op.execute("UPDATE sandbox_tasks SET remote_id = NULL")
    with op.batch_alter_table("sandbox_tasks") as batch:
        batch.alter_column(
            "remote_id",
            existing_type=sa.String(64),
            type_=sa.Integer(),
            postgresql_using="remote_id::integer",
        )
