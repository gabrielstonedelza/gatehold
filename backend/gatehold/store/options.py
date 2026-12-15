"""Settings that administrators change in the console, kept in the database."""

from collections.abc import Callable

from sqlalchemy import Engine
from sqlmodel import Session as DbSession

from gatehold.control import ToolApprovalMode
from gatehold.store import audit
from gatehold.store.models import Option, now
from gatehold.store.writer import Writer

TOOL_APPROVAL = "tool_approval_mode"


class Options:
    def __init__(
        self, database: Engine, write: Writer, changed: Callable[[], None] = lambda: None
    ) -> None:
        """``changed`` is called after a setting changed."""
        self._database = database
        self._write = write
        self._changed = changed
        self._cache: dict[str, str] = {}

    def _get(self, key: str, default: str) -> str:
        if key not in self._cache:
            with DbSession(self._database) as db:
                row = db.get(Option, key)
            self._cache[key] = row.value if row else default
        return self._cache[key]

    def _set(self, key: str, value: str, actor: str) -> None:
        with self._write() as db:
            row = db.get(Option, key)
            before = row.value if row else None
            row = row or Option(key=key, value=value)
            row.value, row.updated_at, row.updated_by = value, now(), actor
            db.add(row)
            audit.record(db, actor, "option.set", f"option:{key}", value=value, before=before)
        self._cache[key] = value
        self._changed()

    def get(self, key: str) -> str | None:
        value = self._get(key, "")
        return value or None

    def put(self, db: DbSession, key: str, value: str) -> None:
        """Inside a change that is going on. Not audited: for Gatehold's own bookkeeping."""
        row = db.get(Option, key) or Option(key=key, value=value)
        row.value, row.updated_at = value, now()
        db.add(row)
        self._cache[key] = value

    @property
    def tool_approval(self) -> ToolApprovalMode:
        return ToolApprovalMode(self._get(TOOL_APPROVAL, ToolApprovalMode.MONITOR.value))

    def set_tool_approval(self, mode: ToolApprovalMode, *, actor: str) -> None:
        self._set(TOOL_APPROVAL, mode.value, actor)
