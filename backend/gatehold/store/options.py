"""Settings that administrators change in the console, kept in the database."""

import json
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from datetime import time as time_of_day
from zoneinfo import ZoneInfo

from sqlalchemy import Engine
from sqlmodel import Session as DbSession

from gatehold.control import QuarantineAction, QuarantineSetting, ToolApprovalMode
from gatehold.engine.repositories import listed
from gatehold.look import Look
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
DAILY_REPORT = "daily_report"
"""JSON: whether, when and in which time zone the daily report is made."""
DAILY_REPORT_UNTIL = "daily_report_until"
"""Until when the last one went."""
PRIVATE_REPOSITORIES = "private_repositories"
"""JSON: since when each counts, by its address."""
PRIVATE_FOR = timedelta(days=90)
"""Nobody checks whether a repository is still private, so a person is asked again."""
POLICY_TRIALS = "policy_trials"
"""Since when each policy that looks back has watched as it is now, as JSON."""
LOOK = "look"
"""JSON: how the console looks for everyone who chose nothing else."""


@dataclass(frozen=True)
class DailyReport:
    enabled: bool = True
    time: str = "18:00"
    time_zone: str = "UTC"

    def __post_init__(self) -> None:
        """Raises ``ValueError`` if this makes no sense."""
        if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", self.time):
            raise ValueError("The time is like 18:00.")
        try:
            ZoneInfo(self.time_zone)
        except (OSError, ValueError, LookupError):
            raise ValueError("There is no such time zone.") from None

    @property
    def at(self) -> time_of_day:
        return time_of_day.fromisoformat(self.time)

    @property
    def zone(self) -> ZoneInfo:
        return ZoneInfo(self.time_zone)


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
    def policy_trials(self) -> dict[str, tuple[str, datetime]]:
        """By the name of the policy: what it did then, and since when."""
        try:
            stored = json.loads(self._get(POLICY_TRIALS, "{}"))
            return {
                str(name): (str(digest), datetime.fromisoformat(since))
                for name, (digest, since) in stored.items()
            }
        except (ValueError, TypeError, AttributeError):
            return {}

    def note_trial(self, db: DbSession, name: str, digest: str | None) -> None:
        """``digest`` is missing if the policy does not watch."""
        trials = self.policy_trials
        if digest is None:
            trials.pop(name, None)
        elif name not in trials or trials[name][0] != digest:
            trials[name] = (digest, now())
        stored = {name: (digest, since.isoformat()) for name, (digest, since) in trials.items()}
        self.put(db, POLICY_TRIALS, json.dumps(stored))

    @property
    def listed_repositories(self) -> dict[str, datetime]:
        """What an administrator said is private, with when that ends. Also what ended."""
        try:
            stored = json.loads(self._get(PRIVATE_REPOSITORIES, "{}"))
            return {
                str(name): datetime.fromisoformat(since) + PRIVATE_FOR
                for name, since in sorted(stored.items())
            }
        except (ValueError, TypeError, AttributeError):
            return {}

    @property
    def private_repositories(self) -> dict[str, datetime]:
        moment = now()
        return {name: until for name, until in self.listed_repositories.items() if until > moment}

    def set_private_repository(self, address: str, private: bool, *, actor: str) -> None:
        """Raises ``ValueError`` if the address does not name one repository."""
        found = listed(address)
        if found is None or len(found.path) < 2:
            raise ValueError("Give host, owner and name, such as github.com/acme/api.")
        kept = {
            name: (until - PRIVATE_FOR).isoformat()
            for name, until in self.listed_repositories.items()
            if name != str(found)
        }
        if private:
            kept[str(found)] = now().isoformat()
        self._set(PRIVATE_REPOSITORIES, json.dumps(dict(sorted(kept.items()))), actor)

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
    def daily_report(self) -> DailyReport:
        try:
            return DailyReport(**json.loads(self._get(DAILY_REPORT, "{}")))
        except (ValueError, TypeError):
            return DailyReport()

    def set_daily_report(self, plan: DailyReport, *, actor: str) -> None:
        if plan == self.daily_report:
            return
        if plan.enabled and not self.daily_report.enabled:
            # What happened while it was off was not wanted.
            self.set_daily_report_until(now())
        self._set(DAILY_REPORT, json.dumps(asdict(plan)), actor)

    @property
    def daily_report_until(self) -> datetime | None:
        value = self.get(DAILY_REPORT_UNTIL)
        return datetime.fromisoformat(value) if value else None

    def set_daily_report_until(self, moment: datetime) -> None:
        with self._write() as db:
            self.put(db, DAILY_REPORT_UNTIL, moment.isoformat())

    @property
    def look(self) -> Look:
        return Look.loads(self._get(LOOK, "")) or Look()

    def set_look(self, look: Look, *, actor: str) -> None:
        if look != self.look:
            self._set(LOOK, look.dumps(), actor)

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
