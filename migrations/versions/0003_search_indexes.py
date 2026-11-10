"""PostgreSQL text search indexes and bounded-width hash indexing for long IOCs."""

from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    op.create_index("ix_samples_workspace_sha1", "samples", ["workspace_id", "sha1"])
    if op.get_bind().dialect.name == "postgresql":
        op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
        op.drop_index("ix_indicators_value", table_name="indicators")
        op.create_index("ix_indicators_value", "indicators", ["value"], postgresql_using="hash")
        op.execute("CREATE INDEX ix_samples_filename_trgm ON samples USING gin (filename gin_trgm_ops)")
        op.execute("CREATE INDEX ix_indicators_value_trgm ON indicators USING gin (value gin_trgm_ops)")
        op.execute(
            "CREATE INDEX ix_evidence_fulltext ON evidence USING gin (to_tsvector('simple'::regconfig, fact::text))"
        )


def downgrade():
    if op.get_bind().dialect.name == "postgresql":
        for name in ["ix_evidence_fulltext", "ix_indicators_value_trgm", "ix_samples_filename_trgm"]:
            op.drop_index(name)
        op.drop_index("ix_indicators_value", table_name="indicators")
        op.create_index("ix_indicators_value", "indicators", ["value"])
    op.drop_index("ix_samples_workspace_sha1", table_name="samples")
