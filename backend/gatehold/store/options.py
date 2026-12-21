"""Settings that administrators change in the console, kept in the database."""

import json
from collections.abc import Callable
from datetime import datetime

from sqlalchemy import Engine
from sqlmodel import Session as DbSession

from gatehold.control import QuarantineAction, QuarantineSetting, ToolApprovalMode
from gatehold.store import audit
from gatehold.store.models import Option, now
from gatehold.store.writer import Writer

TOOL_APPROVAL = "tool_approval_mode"
QUARANTINE = "quarantine_action"
"""``off``, or a ``QuarantineAction``. New installs label; upgrades start with ``off``."""
PACKAGE_CHECKS = "package_checks"
"""``on``: Code Guard asks npm, PyPI and osv.dev about packages. ``off``: it asks nobody."""
PRIVATE_PACKAGES = "private_packages"
"""JSON: patterns of names that are never asked for."""
CODE_REVIEWS = "code_reviews"
"""Since when the AI reviewer gets the changes of agents, or ``off``."""
QUARANTINE_SERVERS = "quarantine_servers"
"""JSON: what each server gets instead, by server id."""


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

    @property
    def package_checks(self) -> bool:
        return self._get(PACKAGE_CHECKS, "on") == "on"

    @property
    def private_packages(self) -> list[str]:
        try:
            return [str(name) for name in json.loads(self._get(PRIVATE_PACKAGES, "[]"))]
        except (ValueError, TypeError):
            return []

    def set_packages(self, *, checks: bool, private: list[str], actor: str) -> None:
        if checks != self.package_checks:
            self._set(PACKAGE_CHECKS, "on" if checks else "off", actor)
        if private != self.private_packages:
            self._set(PRIVATE_PACKAGES, json.dumps(private), actor)

    @property
    def reviews_since(self) -> datetime | None:
        """Missing if the AI reviewer is off, as it is at first."""
        try:
            return datetime.fromisoformat(self._get(CODE_REVIEWS, "off"))
        except ValueError:
            return None

    def set_reviews(self, on: bool, *, actor: str) -> None:
        if on != (self.reviews_since is not None):
            self._set(CODE_REVIEWS, now().isoformat() if on else "off", actor)

    @property
    def quarantine(self) -> QuarantineSetting:
        return QuarantineSetting(self._get(QUARANTINE, QuarantineSetting.LABEL.value))

    @property
    def quarantine_servers(self) -> dict[str, QuarantineSetting]:
        try:
            stored = json.loads(self._get(QUARANTINE_SERVERS, "{}"))
            return {key: QuarantineSetting(value) for key, value in stored.items()}
        except (ValueError, AttributeError):
            return {}

    def quarantine_for(self, server_id: str) -> QuarantineAction | None:
        setting = self.quarantine_servers.get(server_id, self.quarantine)
        return None if setting is QuarantineSetting.OFF else QuarantineAction(setting.value)

    def set_quarantine(
        self,
        setting: QuarantineSetting,
        servers: dict[str, QuarantineSetting],
        *,
        actor: str,
    ) -> None:
        if setting is not self.quarantine:
            self._set(QUARANTINE, setting.value, actor)
        if servers != self.quarantine_servers:
            stored = json.dumps({key: value.value for key, value in sorted(servers.items())})
            self._set(QUARANTINE_SERVERS, stored, actor)
