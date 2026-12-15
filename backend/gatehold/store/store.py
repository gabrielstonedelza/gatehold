"""Both halves of Gatehold's storage, opened together."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Self

import structlog
from pydantic import ValidationError
from sqlalchemy import Engine as Database
from sqlalchemy import delete
from sqlmodel import col

from gatehold.config import Settings
from gatehold.engine.engine import Engine
from gatehold.events import EventBatch
from gatehold.policy.store import Policies
from gatehold.store import audit
from gatehold.store.accounts import Accounts
from gatehold.store.analyst import AnalystStore
from gatehold.store.cases import Cases
from gatehold.store.database import open_database
from gatehold.store.events import EventStore, summary
from gatehold.store.exporters import Exporters
from gatehold.store.inventory import Inventory, NotFoundError
from gatehold.store.live import Live
from gatehold.store.models import Activity, Detection, DetectionStatus, ProcessedBatch
from gatehold.store.outbox import Outbox
from gatehold.store.tokens import ApiTokens, EnrollmentTokens
from gatehold.store.vault import Vault
from gatehold.store.writer import Writer

log = structlog.get_logger(__name__)


@dataclass(frozen=True)
class Store:
    database: Database
    events: EventStore
    inventory: Inventory
    engine: Engine
    policies: Policies
    accounts: Accounts
    api_tokens: ApiTokens
    enrollment: EnrollmentTokens
    cases: Cases
    live: Live
    outbox: Outbox
    exporters: Exporters
    analyst: AnalystStore
    _write: Writer

    @classmethod
    def open(cls, settings: Settings) -> Self:
        settings.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        database = open_database(settings.sqlite_path)
        live = Live()
        outbox = Outbox()
        write = Writer(database, live, outbox)
        vault = Vault(settings)
        policies = Policies(database, write, settings.policies)
        return cls(
            database=database,
            events=EventStore(settings.events_dir),
            inventory=Inventory(write, policies.invalidate),
            engine=Engine(),
            policies=policies,
            accounts=Accounts(
                database,
                write,
                vault,
                idle=timedelta(minutes=settings.session_idle_minutes),
                longest=timedelta(hours=settings.session_longest_hours),
            ),
            api_tokens=ApiTokens(database, write),
            enrollment=EnrollmentTokens(database, write),
            cases=Cases(write),
            live=live,
            outbox=outbox,
            exporters=Exporters(database, write, outbox, vault, local_only=settings.local_only),
            analyst=AnalystStore(database, write, vault),
            _write=write,
        )

    def add(self, batch: EventBatch) -> None:
        """Store a batch and look for threats in it. If this fails halfway, the batch can be sent
        again: events replace themselves, and the rest is one transaction."""
        self.events.write(batch.events, batch.batch_id)
        with self._write() as db:
            if db.get(ProcessedBatch, batch.batch_id) is not None:
                return
            db.add(ProcessedBatch(id=batch.batch_id))
            db.flush()
            changes = self.inventory.record(db, batch)
            db.flush()
            try:
                with db.begin_nested():
                    self.engine.process(db, batch, changes)
            except Exception as error:
                # The events are worth keeping even so, and a batch that can never be processed
                # must not be sent again forever.
                log.error("detection_failed", batch=batch.batch_id, error=type(error).__name__)
            self.outbox.add_messages(db, batch.events, batch.sessions)
        if self.live.watched:
            self.live.publish([("event", summary(event)) for event in batch.events])
        if changes:
            self.policies.invalidate()

    def set_detection_status(
        self, detection_id: str, status: DetectionStatus, *, actor: str
    ) -> None:
        with self._write() as db:
            detection = db.get(Detection, detection_id)
            if detection is None:
                raise NotFoundError
            detection.status = status
            db.add(detection)
            audit.record(
                db, actor, "detection.set_status", f"detection:{detection_id}", status=status.value
            )

    def forget(self, retention_days: int) -> None:
        """Delete bookkeeping that is no longer needed."""
        oldest = datetime.now(UTC) - timedelta(days=retention_days)
        with self._write() as db:
            db.exec(delete(ProcessedBatch).where(col(ProcessedBatch.processed_at) < oldest))
            db.exec(delete(Activity).where(col(Activity.hour) < oldest))
            self.exporters.clean_up(db)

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
