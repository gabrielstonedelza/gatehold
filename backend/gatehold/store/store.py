"""Both halves of Gatehold's storage, opened together."""

from dataclasses import dataclass
from typing import Self

from sqlalchemy import Engine

from gatehold.config import Settings
from gatehold.store.database import open_database
from gatehold.store.events import EventStore


@dataclass(frozen=True)
class Store:
    database: Engine
    events: EventStore

    @classmethod
    def open(cls, settings: Settings) -> Self:
        settings.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        return cls(
            database=open_database(settings.sqlite_path),
            events=EventStore(settings.events_dir),
        )

    def close(self) -> None:
        self.database.dispose()
