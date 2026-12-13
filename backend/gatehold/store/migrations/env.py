"""Alembic environment. Only ever run through ``open_database``, which supplies the connection."""

from alembic import context
from sqlmodel import SQLModel

from gatehold.store import models  # noqa: F401  (registers the tables)

context.configure(
    connection=context.config.attributes["connection"],
    target_metadata=SQLModel.metadata,
    render_as_batch=True,  # SQLite cannot ALTER most things in place
)
with context.begin_transaction():
    context.run_migrations()
