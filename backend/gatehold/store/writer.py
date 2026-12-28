"""The one way to change the database."""

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import structlog
from sqlalchemy import Engine, event
from sqlalchemy.exc import DatabaseError
from sqlmodel import Session as DbSession

from gatehold.store.live import Live
from gatehold.store.models import Case, Detection
from gatehold.store.outbox import Outbox, note_changes
from gatehold.store.storage import Storage, is_storage_problem

log = structlog.get_logger(__name__)


class _Session(DbSession):
    """Remembers what has to be said once the transaction is permanent."""


@event.listens_for(_Session, "after_flush")
def _note(db: DbSession, _context: Any) -> None:
    note_changes(db)
    for row in (*db.new, *db.dirty):
        if isinstance(row, Detection | Case):
            kind = "case" if isinstance(row, Case) else "detection"
            db.info.setdefault("changed", {})[kind, row.id] = {
                "id": row.id,
                "title": row.title,
                "severity": row.severity.value,
                "status": row.status.value,
            }


class Writer:
    """Every change reads before it writes, so only one may run at a time. Changes to detections
    and cases are announced, and audited changes logged, once they are permanent. Exporters find
    them in the outbox."""

    def __init__(self, database: Engine, live: Live, outbox: Outbox, storage: Storage) -> None:
        self._database = database
        self._live = live
        self._outbox = outbox
        self._storage = storage
        self._lock = threading.Lock()

    @contextmanager
    def __call__(self) -> Iterator[DbSession]:
        """A transaction, committed at the end unless something is raised."""
        try:
            with self._lock, _Session(self._database) as db:
                yield db
                db.flush()
                self._outbox.collect(db)
                db.commit()
                changed, audited = db.info.get("changed", {}), db.info.get("audited", [])
                for entry in audited:
                    log.info("audit", **entry)
                sent_out = "sent_out" in db.info
        except DatabaseError as error:
            if is_storage_problem(error):
                self._storage.failed(error)
            raise
        if sent_out:
            self._outbox.announce()
        self._live.publish([(kind, data) for (kind, _), data in changed.items()])
