"""Both halves of Gatehold's storage, opened together."""

from dataclasses import dataclass
from pathlib import Path
from typing import Self

import structlog
from pydantic import ValidationError
from sqlalchemy import Engine

from gatehold.config import Settings
from gatehold.events import EventBatch
from gatehold.store.database import open_database
from gatehold.store.events import EventStore
from gatehold.store.inventory import Inventory

log = structlog.get_logger(__name__)


@dataclass(frozen=True)
class Store:
    database: Engine
    events: EventStore
    inventory: Inventory

    @classmethod
    def open(cls, settings: Settings) -> Self:
        settings.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        database = open_database(settings.sqlite_path)
        return cls(
            database=database,
            events=EventStore(settings.events_dir),
            inventory=Inventory(database),
        )

    def add(self, batch: EventBatch) -> None:
        """Store a batch. Both steps can be repeated, so a failure in between is made good when
        the batch is sent again."""
        self.events.write(batch.events, batch.batch_id)
        self.inventory.record(batch)

    def collect_spool(self, directory: Path) -> None:
        """Store batches that ``gatehold wrap`` processes saved here while the server was down."""
        for path in sorted(directory.glob("*.json")):
            try:
                batch = EventBatch.model_validate_json(path.read_bytes())
            except FileNotFoundError:  # its sender has just delivered it
                continue
            except ValidationError:
                log.error("batch_rejected", batch=path.name)
                path.rename(path.with_suffix(".rejected"))
                continue
            self.add(batch)
            path.unlink(missing_ok=True)

    def close(self) -> None:
        self.database.dispose()
