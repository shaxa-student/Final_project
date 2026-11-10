from alembic import context

from apps.api.aegis import models  # noqa: F401
from apps.api.aegis.db import Base, engine

with engine.connect() as connection:
    context.configure(connection=connection, target_metadata=Base.metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()
