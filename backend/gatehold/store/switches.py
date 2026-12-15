"""Kill switches (addendum 01, A5): stop the calls of an agent, a session, a server, or all."""

from collections.abc import Callable

from sqlalchemy import Engine
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.control import SwitchScope
from gatehold.store import audit
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import Agent, KillSwitch, McpServer, now
from gatehold.store.writer import Writer


class AlreadyReleasedError(Exception):
    pass


class KillSwitches:
    def __init__(
        self, database: Engine, write: Writer, changed: Callable[[], None] = lambda: None
    ) -> None:
        """``changed`` is called after a switch was engaged or released."""
        self._database = database
        self._write = write
        self._changed = changed
        self._engaged: list[KillSwitch] | None = None

    def engaged(self) -> list[KillSwitch]:
        """Newest first."""
        if self._engaged is None:
            with DbSession(self._database) as db:
                self._engaged = list(
                    db.exec(
                        select(KillSwitch)
                        .where(col(KillSwitch.released_at).is_(None))
                        .order_by(col(KillSwitch.engaged_at).desc())
                    )
                )
        return self._engaged

    def everyone(self, limit: int = 200) -> list[KillSwitch]:
        """Engaged and released, newest first."""
        with DbSession(self._database) as db:
            return list(
                db.exec(select(KillSwitch).order_by(col(KillSwitch.engaged_at).desc()).limit(limit))
            )

    def engage(
        self, scope: SwitchScope, target_id: str | None, reason: str, *, actor: str
    ) -> KillSwitch:
        """Engaging one that is engaged already changes nothing."""
        target_id = None if scope is SwitchScope.GLOBAL else target_id
        with self._write() as db:
            if scope is SwitchScope.AGENT and (target_id is None or not db.get(Agent, target_id)):
                raise NotFoundError("agent")
            if scope is SwitchScope.SERVER and (
                target_id is None or not db.get(McpServer, target_id)
            ):
                raise NotFoundError("server")
            if scope is SwitchScope.SESSION and not target_id:
                raise NotFoundError("session")
            same = db.exec(
                select(KillSwitch)
                .where(KillSwitch.scope == scope)
                .where(KillSwitch.target_id == target_id)
                .where(col(KillSwitch.released_at).is_(None))
            ).first()
            if same is not None:
                db.expunge(same)
                return same
            switch = KillSwitch(scope=scope, target_id=target_id, reason=reason, engaged_by=actor)
            db.add(switch)
            audit.record(
                db,
                actor,
                "kill_switch.engage",
                f"kill_switch:{switch.id}",
                scope=scope.value,
                target_id=target_id,
                reason=reason,
            )
            db.flush()
            db.expunge(switch)
        self._engaged = None
        self._changed()
        return switch

    def release(self, switch_id: str, *, actor: str) -> KillSwitch:
        with self._write() as db:
            switch = db.get(KillSwitch, switch_id)
            if switch is None:
                raise NotFoundError("kill switch")
            if switch.released_at is not None:
                raise AlreadyReleasedError
            switch.released_at, switch.released_by = now(), actor
            db.add(switch)
            audit.record(db, actor, "kill_switch.release", f"kill_switch:{switch.id}")
            db.flush()
            db.expunge(switch)
        self._engaged = None
        self._changed()
        return switch
