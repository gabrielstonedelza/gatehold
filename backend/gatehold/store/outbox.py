"""What other systems still have to be told.

A change and the note about it are one transaction, so neither exists without the other. Each
exporter goes through the notes at its own pace, and remembers how far it got. Nothing here waits
for another system, so a slow one never holds up recording.
"""

import threading
from collections.abc import Callable, Sequence
from typing import Any

from sqlalchemy import inspect
from sqlmodel import Session as DbSession
from sqlmodel import col, delete, func, select

from gatehold.events import Event, SessionInfo, new_id
from gatehold.store.models import (
    Agent,
    Case,
    Detection,
    McpServer,
    Outgoing,
    Subject,
    now,
)

MAX_WAITING = 20_000
"""Entries kept for an exporter that cannot deliver. The oldest are given up first."""

_TELLING = {
    Detection: ("status", "severity", "title", "case_id"),
    Case: ("status", "severity", "title", "summary"),
}
"""Changes worth telling others about. A detection that merely happens again is not."""


def note_changes(db: DbSession) -> None:
    """Remember what the session has just written. To be called after each flush."""
    changed: dict[tuple[str, str], bool] = db.info.setdefault("outgoing", {})
    for row in (*db.new, *db.dirty):
        if not isinstance(row, Detection | Case):
            continue
        key = (type(row).__name__, row.id)
        state = inspect(row).attrs
        if row in db.new:
            changed[key] = True
        elif any(state[name].history.has_changes() for name in _TELLING[type(row)]):
            changed.setdefault(key, False)


def detection_data(db: DbSession, row: Detection) -> dict[str, Any]:
    from gatehold.engine.engine import CLASSES

    agent = db.get(Agent, row.agent_id) if row.agent_id else None
    server = db.get(McpServer, row.server_id) if row.server_id else None
    data = row.model_dump(mode="json", exclude={"fingerprint"})
    return {
        **data,
        "class_name": CLASSES[row.class_code].name,
        "agent_name": agent.name if agent else None,
        "server_name": server.name if server else None,
    }


def case_data(db: DbSession, row: Case) -> dict[str, Any]:
    detections = select(func.count()).where(Detection.case_id == row.id)
    data = row.model_dump(mode="json", exclude={"ai_summary", "ai_summary_at", "ai_summary_model"})
    return {**data, "detections": db.exec(detections).one()}


def message_data(event: Event, agents: dict[str, str], servers: dict[str, str]) -> dict[str, Any]:
    """Without the content, which is long, and best kept in one place."""
    return {
        **event.model_dump(mode="json", exclude={"args_redacted", "result_redacted"}),
        "agent_name": agents.get(event.agent_id),
        "server_name": servers.get(event.server_id),
    }


class Outbox:
    def __init__(self) -> None:
        self._wanted: frozenset[Subject] = frozenset()
        self._lock = threading.Lock()
        self._listeners: list[Callable[[], None]] = []

    def want(self, subjects: frozenset[Subject]) -> None:
        """What any exporter asked for. Nothing else is noted."""
        self._wanted = subjects

    def listen(self, listener: Callable[[], None]) -> None:
        """Have this called, from any thread, when there is something new."""
        with self._lock:
            self._listeners.append(listener)

    def _add(self, db: DbSession, subject: Subject, kind: str, items: list[dict[str, Any]]) -> None:
        db.add(Outgoing(subject=subject, kind=kind, items=items))
        db.info["sent_out"] = True

    def collect(self, db: DbSession) -> None:
        """Add what ``note_changes`` found. To be called just before the transaction ends."""
        changed: dict[tuple[str, str], bool] = db.info.pop("outgoing", {})
        for (table, row_id), created in changed.items():
            action = "created" if created else "changed"
            if table == "Detection" and Subject.DETECTIONS in self._wanted:
                if detection := db.get(Detection, row_id):
                    data = detection_data(db, detection)
                    item = {"id": new_id(), "ts": now().isoformat(), "data": data}
                    self._add(db, Subject.DETECTIONS, f"detection.{action}", [item])
            elif (
                table == "Case" and Subject.CASES in self._wanted and (case := db.get(Case, row_id))
            ):
                item = {"id": new_id(), "ts": now().isoformat(), "data": case_data(db, case)}
                self._add(db, Subject.CASES, f"case.{action}", [item])

    def add_messages(
        self, db: DbSession, events: Sequence[Event], sessions: Sequence[SessionInfo]
    ) -> None:
        if Subject.MESSAGES not in self._wanted or not events:
            return
        agents = {session.agent_id: session.agent_name for session in sessions}
        servers = {session.server_id: session.server_name for session in sessions}
        items = [
            {
                "id": event.id,
                "ts": event.ts.isoformat(),
                "data": message_data(event, agents, servers),
            }
            for event in events
        ]
        self._add(db, Subject.MESSAGES, "message", items)

    def wants(self, subject: Subject) -> bool:
        return subject in self._wanted

    def add_approval(self, db: DbSession, data: dict[str, Any]) -> None:
        if Subject.APPROVALS in self._wanted:
            # The id of the request, so that the link leads to it.
            item = {"id": data["id"], "ts": now().isoformat(), "data": data}
            self._add(db, Subject.APPROVALS, "approval.requested", [item])

    def add_digest(self, db: DbSession, data: dict[str, Any]) -> None:
        if Subject.REGISTER in self._wanted:
            self._add(db, Subject.REGISTER, "register.digest", [data])

    def announce(self) -> None:
        with self._lock:
            listeners = list(self._listeners)
        for listener in listeners:
            listener()


def last_id(db: DbSession) -> int:
    return db.exec(select(func.max(Outgoing.id))).one() or 0


def clean_up(db: DbSession, done: int | None) -> None:
    """Delete what everyone has, up to the id ``done``, and what is too much to keep. The last entry
    always stays, because new exporters start after it."""
    last = last_id(db)
    upto = max(last if done is None else done, last - MAX_WAITING)
    db.exec(delete(Outgoing).where(col(Outgoing.id) <= upto, col(Outgoing.id) < last))
