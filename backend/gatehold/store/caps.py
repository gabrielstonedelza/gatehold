"""Usage caps (addendum 01, A5), as administrators set them, and counted across proxies.

Caps per session are counted by each proxy. Caps per agent or for everyone are counted here, from
the calls that proxies report. Counts start again when the server starts: they are kept in memory.
"""

import threading
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime

from sqlalchemy import Engine
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.control import CapScope
from gatehold.events import Decision, Direction, Event
from gatehold.policy.caps import Cap, Exceeded, Meter
from gatehold.store import audit
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import Agent, UsageCap
from gatehold.store.writer import Writer

LONGEST_WINDOW_S = 86_400


class UsageCaps:
    def __init__(
        self, database: Engine, write: Writer, changed: Callable[[], None] = lambda: None
    ) -> None:
        """``changed`` is called when caps, or what is exceeded, changed."""
        self._database = database
        self._write = write
        self._changed = changed
        self._enabled: list[Cap] | None = None
        self._meters: dict[tuple[str, str | None], Meter] = {}
        self._exceeded: dict[tuple[str, str | None], Exceeded] = {}
        self._lock = threading.Lock()

    # --- For administrators

    def everyone(self) -> list[UsageCap]:
        with DbSession(self._database) as db:
            return list(db.exec(select(UsageCap).order_by(col(UsageCap.scope), col(UsageCap.id))))

    def put(self, cap: UsageCap, *, actor: str) -> UsageCap:
        """Adds the cap, or changes the one with its id."""
        with self._write() as db:
            if cap.scope is CapScope.GLOBAL:
                cap.agent_id = None
            if cap.agent_id is not None and db.get(Agent, cap.agent_id) is None:
                raise NotFoundError("agent")
            stored = db.get(UsageCap, cap.id)
            if stored is None:
                stored = cap
            else:
                for name, value in cap.model_dump(exclude={"id"}).items():
                    setattr(stored, name, value)
            db.add(stored)
            audit.record(
                db,
                actor,
                "cap.set",
                f"cap:{stored.id}",
                scope=stored.scope.value,
                agent_id=stored.agent_id,
                metric=stored.metric.value,
                window_s=stored.window_s,
                limit=stored.limit,
                when_over=stored.action.value,
                enabled=stored.enabled,
            )
            db.flush()
            db.expunge(stored)
        self._forget(stored.id)
        return stored

    def remove(self, cap_id: str, *, actor: str) -> None:
        with self._write() as db:
            cap = db.get(UsageCap, cap_id)
            if cap is None:
                raise NotFoundError("cap")
            db.delete(cap)
            audit.record(db, actor, "cap.delete", f"cap:{cap_id}")
        self._forget(cap_id)

    # --- For the guard

    def enabled(self) -> list[Cap]:
        if self._enabled is None:
            with DbSession(self._database) as db:
                rows = db.exec(select(UsageCap).where(col(UsageCap.enabled)))
                self._enabled = [Cap.model_validate(row, from_attributes=True) for row in rows]
        return self._enabled

    def exceeded(self) -> list[Exceeded]:
        moment = datetime.now(UTC)
        with self._lock:
            return [found for found in self._exceeded.values() if found.until > moment]

    def count(self, events: Sequence[Event]) -> dict[str, str]:
        """Counts the calls that reached servers, for caps per agent or for everyone. Returns the
        calls that went over a cap, by event id, with the cap's id."""
        spanning = [cap for cap in self.enabled() if cap.scope is not CapScope.SESSION]
        if not spanning:
            return {}
        crossed: dict[str, str] = {}
        news = False
        for event in sorted(events, key=lambda e: e.ts):
            if (
                event.direction is not Direction.REQUEST
                or event.method != "tools/call"
                or not event.tool_name
                or event.policy_decision is Decision.BLOCK
            ):
                continue
            at = event.ts.timestamp()
            for cap in spanning:
                if not cap.applies(event.agent_id):
                    continue
                key = (cap.id, event.agent_id if cap.scope is CapScope.AGENT else None)
                with self._lock:
                    meter = self._meters.setdefault(key, Meter(LONGEST_WINDOW_S))
                meter.add(event.bytes_out, event.tool_name, at)
                if meter.value(cap.metric, cap.window_s, at) <= cap.limit:
                    continue
                until = datetime.fromtimestamp(meter.clear_after(cap, time.time()), UTC)
                with self._lock:
                    before = self._exceeded.get(key)
                    self._exceeded[key] = Exceeded(cap_id=cap.id, agent_id=key[1], until=until)
                if before is None or before.until <= datetime.now(UTC):
                    # The first call over it. Later ones are told by the proxies.
                    crossed.setdefault(event.id, cap.id)
                    news = True
        if news:
            self._changed()
        return crossed

    def _forget(self, cap_id: str) -> None:
        self._enabled = None
        with self._lock:
            for key in [key for key in self._meters if key[0] == cap_id]:
                del self._meters[key]
            for key in [key for key in self._exceeded if key[0] == cap_id]:
                del self._exceeded[key]
        self._changed()


def describe(cap: UsageCap) -> str:
    return Cap.model_validate(cap, from_attributes=True).describe()
