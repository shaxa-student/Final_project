"""Remember the bot's live progress message for each file, so it survives restarts."""

import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"


def upgrade():
    op.add_column("telegram_requests", sa.Column("card_message_id", sa.BigInteger(), nullable=True))


def downgrade():
    op.drop_column("telegram_requests", "card_message_id")
