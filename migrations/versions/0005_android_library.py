"""Normalize previously inspected APKs for the Android-only library."""

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade():
    samples = sa.table("samples", sa.column("id"), sa.column("mime"))
    analyses = sa.table("analyses", sa.column("id"), sa.column("sample_id"))
    stages = sa.table("stages", sa.column("analysis_id"), sa.column("name"), sa.column("output", sa.JSON))
    apk_ids = (
        sa.select(analyses.c.sample_id)
        .join(stages, stages.c.analysis_id == analyses.c.id)
        .where(stages.c.name == "metadata", stages.c.output["format"].as_string() == "APK")
    )
    op.execute(
        samples.update()
        .where(samples.c.id.in_(apk_ids))
        .values(mime="application/vnd.android.package-archive")
    )


def downgrade():
    # The corrected MIME type is valid in both versions; retain it.
    pass
