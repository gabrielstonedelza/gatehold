"""SQLite engine and schema migrations."""

from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, event
from sqlmodel import create_engine


def open_database(path: Path) -> Engine:
    """Open the database, creating it or migrating it to the current schema."""
    engine = create_engine(f"sqlite:///{path}")

    @event.listens_for(engine, "connect")
    def _pragmas(connection: Any, _record: Any) -> None:
        cursor = connection.cursor()
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    config = Config()
    config.set_main_option("script_location", "gatehold.store:migrations")
    with engine.connect() as connection:
        # SQLite changes most things by rebuilding the table, which foreign keys would prevent.
        # The setting has no effect inside a transaction, so it comes first.
        connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
        # Python would otherwise not start a transaction for schema changes.
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
        connection.commit()
    engine.dispose()  # new connections enforce foreign keys again
    return engine
