"""Both halves of Gatehold's storage, opened together."""

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Self

import duckdb
import structlog
from pydantic import ValidationError
from sqlalchemy import Engine as Database
from sqlalchemy import delete
from sqlalchemy.exc import SQLAlchemyError
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.config import Settings
from gatehold.engine.analyze import Analyzer
from gatehold.engine.catalog import Catalog
from gatehold.engine.engine import Engine
from gatehold.events import EventBatch, new_id
from gatehold.policy.profiles import Profiles
from gatehold.policy.store import Policies
from gatehold.store import audit
from gatehold.store.accounts import Accounts
from gatehold.store.analyst import AnalystStore
from gatehold.store.approvals import Approvals
from gatehold.store.caps import UsageCaps
from gatehold.store.cases import Cases
from gatehold.store.code import Code
from gatehold.store.coverage import Coverage
from gatehold.store.database import open_database
from gatehold.store.events import EventStore, summary
from gatehold.store.exporters import Exporters
from gatehold.store.governance import Reports, Simulations
from gatehold.store.grants import Grants
from gatehold.store.inventory import Inventory, NotFoundError
from gatehold.store.live import Live
from gatehold.store.models import (
    Activity,
    Agent,
    AgentRegister,
    Detection,
    DetectionStatus,
    ProcessedBatch,
    Subject,
    User,
    now,
)
from gatehold.store.options import Options
from gatehold.store.outbox import Outbox
from gatehold.store.packages import Packages
from gatehold.store.pins import Pins
from gatehold.store.register import Register
from gatehold.store.reviews import Reviews
from gatehold.store.storage import Storage
from gatehold.store.switches import KillSwitches
from gatehold.store.tokens import ApiTokens, EnrollmentTokens
from gatehold.store.vault import Vault
from gatehold.store.writer import Writer

log = structlog.get_logger(__name__)

DIGEST_AT = "register_digest_at"
DIGEST_EVERY = timedelta(days=7)
STORAGE_CHECKED_AT = "storage_checked_at"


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
    profiles: Profiles
    options: Options
    register: Register
    switches: KillSwitches
    grants: Grants
    simulations: Simulations
    reports: Reports
    caps: UsageCaps
    pins: Pins
    approvals: Approvals
    cases: Cases
    code: Code
    reviews: Reviews
    live: Live
    outbox: Outbox
    exporters: Exporters
    analyst: AnalystStore
    storage: Storage
    _write: Writer
    coverage: Coverage = field(default_factory=Coverage)
    """What was heard from the programs that ask this server."""

    @classmethod
    def open(cls, settings: Settings) -> Self:
        settings.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        database = open_database(settings.sqlite_path)
        live = Live()
        outbox = Outbox()
        storage = Storage(settings.data_dir, lambda: live.publish([("storage", {})]))
        write = Writer(database, live, outbox, storage)
        vault = Vault(settings)
        policies = Policies(database, write, settings.policies)
        inventory = Inventory(write, policies.invalidate)
        profiles = Profiles(
            database,
            write,
            Catalog.load(settings.catalog).scopes,
            settings.profiles,
            policies.invalidate,
        )
        options = Options(database, write, policies.invalidate)

        def switched() -> None:
            policies.invalidate()
            live.publish([("switch", {})])

        switches = KillSwitches(database, write, switched)

        def granted() -> None:
            policies.invalidate()
            live.publish([("grant", {})])

        grants = Grants(database, write, granted)
        policies.grants = grants
        caps = UsageCaps(database, write, policies.invalidate)
        policies.profiles, policies.options, policies.switches = profiles, options, switches
        policies.caps = caps
        inventory.on_new_agent = profiles.ensure
        engine = Engine(probing_denials=settings.probing_denials)
        approvals = Approvals(
            database,
            write,
            inventory,
            switches,
            outbox,
            live,
            timeout_s=settings.approval_timeout_seconds,
            changed=policies.invalidate,
        )
        code = Code(
            database,
            write,
            inventory,
            engine,
            approvals,
            switches,
            Packages(database, write, options),
            settings.data_dir / "code-guard.key",
            policies.invalidate,
            policies=policies.all,
            analyzer=Analyzer(Catalog.load(settings.catalog)),
            private=lambda: [
                name for name, until in options.private_repositories.items() if until > now()
            ],
        )
        store = cls(
            database=database,
            events=EventStore(settings.events_dir),
            inventory=inventory,
            engine=engine,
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
            profiles=profiles,
            options=options,
            register=Register(database, write),
            switches=switches,
            grants=grants,
            simulations=Simulations(database, write),
            reports=Reports(database, write, options, settings.data_dir),
            caps=caps,
            pins=Pins(database, write, engine),
            approvals=approvals,
            cases=Cases(write),
            code=code,
            reviews=Reviews(database, write, engine, options),
            live=live,
            outbox=outbox,
            exporters=Exporters(database, write, outbox, vault, local_only=settings.local_only),
            analyst=AnalystStore(database, write, vault),
            storage=storage,
            _write=write,
        )
        store.approvals.grants = grants
        return store

    def add(self, batch: EventBatch) -> None:
        """Store a batch and look for threats in it. If this fails halfway, the batch can be sent
        again: events replace themselves, and the rest is one transaction."""
        batch = self._count(batch)
        try:
            self.events.write(batch.events, batch.batch_id)
        except (duckdb.Error, OSError) as error:
            self.storage.failed(error)
            raise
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
        if changes or self.inventory.new_agents:
            self.policies.invalidate()

    def _count(self, batch: EventBatch) -> EventBatch:
        """Counts the calls for usage caps that span proxies, once per batch, and marks those
        that went over a cap."""
        with DbSession(self.database) as db:
            if db.get(ProcessedBatch, batch.batch_id) is not None:
                return batch
        crossed = self.caps.count(batch.events)
        if not crossed:
            return batch
        events = [
            event.model_copy(update={"cap_triggered": crossed[event.id]})
            if event.id in crossed and not event.cap_triggered
            else event
            for event in batch.events
        ]
        return batch.model_copy(update={"events": events})

    def note(self, actor: str, action: str, target: str) -> None:
        """In the audit log, for what changes nothing in the database."""
        with self._write() as db:
            audit.record(db, actor, action, target)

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

    def review_register(self) -> None:
        """Detections for overdue reviews, and once a week, for exporters that want it, the agents
        that nobody owns."""
        at = now()
        with self._write() as db:
            self.engine.check_register(db, at)
            last = self.options.get(DIGEST_AT)
            if not self.outbox.wants(Subject.REGISTER) or (
                last and datetime.fromisoformat(last) > at - DIGEST_EVERY
            ):
                return
            active = {user.id for user in db.exec(select(User).where(User.active))}
            unowned = [
                {"id": agent.id, "name": agent.name, "last_seen": agent.last_seen.isoformat()}
                for agent, entry in db.exec(
                    select(Agent, AgentRegister).join(
                        AgentRegister, col(AgentRegister.agent_id) == Agent.id, isouter=True
                    )
                )
                if entry is None or entry.owner_user_id not in active
            ]
            if unowned:
                self.outbox.add_digest(
                    db,
                    {
                        "id": new_id(),
                        "ts": at.isoformat(),
                        "title": f"{len(unowned)} agents without an owner",
                        "summary": "Agents nobody answers for: "
                        + ", ".join(agent["name"] for agent in unowned[:20]),
                        "severity": "info",
                        "agents": unowned,
                    },
                )
            self.options.put(db, DIGEST_AT, at.isoformat())

    def check_storage(self) -> None:
        """After saving failed, find out by saving something whether it works again. That a change
        went through is not enough: one that changes nothing always does."""
        if self.storage.failing:
            try:
                self.storage.probe()
                with self._write() as db:
                    self.options.put(db, STORAGE_CHECKED_AT, now().isoformat())
            except (SQLAlchemyError, OSError):
                return
            self.storage.recovered()
        self.storage.tell()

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
