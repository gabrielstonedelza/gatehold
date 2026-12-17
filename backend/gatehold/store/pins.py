"""Server pins (addendum 01, A6), and checking a server against them.

A server's id comes from its whole command, so a new version is a new server. Pins therefore hold
for every server with the same name and transport: the new version is checked against the pin
that the old one left.
"""

from collections.abc import Sequence
from typing import Any

from sqlalchemy import Engine
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.engine.engine import Engine as Detector
from gatehold.events import SessionInfo
from gatehold.policy.pins import Observed, problems
from gatehold.store import audit
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import McpServer, ServerPin, now
from gatehold.store.writer import Writer

WRAP = "gatehold wrap"
"""Who creates the pins that a person confirms."""


class PinCheck:
    def __init__(self, found: list[str], refused: bool, created: int = 0) -> None:
        self.found, self.refused, self.created = found, refused, created


class Pins:
    def __init__(self, database: Engine, write: Writer, engine: Detector) -> None:
        self._database = database
        self._write = write
        self._engine = engine

    def everyone(self) -> list[tuple[ServerPin, McpServer]]:
        with DbSession(self._database) as db:
            return list(
                db.exec(
                    select(ServerPin, McpServer)
                    .where(ServerPin.server_id == McpServer.id)
                    .order_by(col(McpServer.name), col(ServerPin.pin_type))
                )
            )

    def check(self, info: SessionInfo, observed: Sequence[Observed]) -> PinCheck:
        """Compares the server with its pins. A server without pins gets unenforced ones."""
        with self._write() as db:
            if db.get(McpServer, info.server_id) is None:
                # Not the whole session: which agent this is, it has not said yet.
                server = McpServer(
                    id=info.server_id,
                    name=info.server_name,
                    transport=info.transport,
                    command_or_url=info.target,
                )
                db.add(server)
                db.flush()
            pins = db.exec(
                select(ServerPin)
                .where(ServerPin.server_id == McpServer.id)
                .where(McpServer.name == info.server_name)
                .where(McpServer.transport == info.transport)
            ).all()
            if not pins:
                for item in observed:
                    pin = ServerPin(
                        server_id=info.server_id, pin_type=item.pin_type, pin_value=item.value
                    )
                    db.add(pin)
                    audit.record(
                        db,
                        WRAP,
                        "pin.create",
                        f"pin:{pin.id}",
                        server=info.server_name,
                        pin_type=item.pin_type.value,
                    )
                return PinCheck([], refused=False, created=len(observed))
            found: list[str] = []
            refused = False
            for pin in pins:
                differs = problems(
                    [(pin.pin_type, pin.pin_value, pin.allowed_source)], observed, info.target
                )
                found += differs
                refused = refused or (bool(differs) and pin.enforced)
            found = list(dict.fromkeys(found))
            if found:
                self._engine.report_pin(db, info, found, refused=refused)
            return PinCheck(found, refused)

    def change(
        self,
        pin_id: str,
        *,
        actor: str,
        pin_value: str | None = None,
        enforced: bool | None = None,
        allowed_source: dict[str, Any] | None = None,
        confirm: bool = False,
    ) -> ServerPin:
        with self._write() as db:
            pin = db.get(ServerPin, pin_id)
            if pin is None:
                raise NotFoundError("pin")
            changes: dict[str, Any] = {}
            if pin_value is not None and pin_value != pin.pin_value:
                pin.pin_value = changes["pin_value"] = pin_value
            if enforced is not None and enforced != pin.enforced:
                pin.enforced = changes["enforced"] = enforced
            if allowed_source is not None and allowed_source != pin.allowed_source:
                pin.allowed_source = changes["allowed_source"] = allowed_source
            if confirm and pin.confirmed_at is None:
                pin.confirmed_by, pin.confirmed_at = actor, now()
                changes["confirmed"] = True
            if changes:
                db.add(pin)
                audit.record(db, actor, "pin.change", f"pin:{pin.id}", **changes)
            db.flush()
            db.expunge(pin)
            return pin

    def remove(self, pin_id: str, *, actor: str) -> None:
        with self._write() as db:
            pin = db.get(ServerPin, pin_id)
            if pin is None:
                raise NotFoundError("pin")
            db.delete(pin)
            audit.record(db, actor, "pin.delete", f"pin:{pin_id}")
