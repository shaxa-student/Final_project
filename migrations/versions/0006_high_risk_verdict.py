"""Label existing machine-scored samples with score >= 70 as high_risk.

New analyses already receive the high_risk label; this updates records scored before it
existed. Analyst-reviewed verdicts are never changed.
"""

import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def samples():
    return sa.table(
        "samples",
        sa.column("verdict", sa.String),
        sa.column("score", sa.Integer),
        sa.column("human_reviewed", sa.Boolean),
    )


def upgrade():
    t = samples()
    op.execute(
        t.update()
        .where(t.c.human_reviewed.is_(False), t.c.score >= 70, t.c.verdict == "suspicious")
        .values(verdict="high_risk")
    )


def downgrade():
    t = samples()
    op.execute(
        t.update()
        .where(t.c.human_reviewed.is_(False), t.c.verdict == "high_risk")
        .values(verdict="suspicious")
    )
