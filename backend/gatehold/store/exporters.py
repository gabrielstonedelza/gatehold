"""Exporters: where they send to, and how far they got."""

import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError
from sqlalchemy import Engine
from sqlmodel import Session as DbSession
from sqlmodel import col, func, select

from gatehold.events import Severity
from gatehold.exporters.model import (
    CefConfig,
    HecConfig,
    JsonlConfig,
    WebhookConfig,
    config_adapter,
)
from gatehold.local import LOCKED, is_here
from gatehold.store import audit
from gatehold.store.accounts import ConflictError
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import Exporter, ExporterType, Outgoing, Subject, now
from gatehold.store.outbox import Outbox, clean_up, last_id
from gatehold.store.vault import Vault, WrongKeyError
from gatehold.store.writer import Writer

AnyConfig = WebhookConfig | HecConfig | CefConfig | JsonlConfig

_WHERE = ("url", "host", "port", "protocol")
"""Fields that decide who gets the credentials."""


class InvalidError(Exception):
    """The configuration makes no sense. The text does not repeat what was given."""


@dataclass(frozen=True)
class Plan:
    """What an exporter should be like."""

    name: str
    config: dict[str, Any]
    """Fields that are left out stay as they are."""
    enabled: bool
    subjects: frozenset[Subject]
    min_severity: Severity
    include_excerpts: bool


def _parse(config: dict[str, Any]) -> AnyConfig:
    try:
        return config_adapter.validate_python(config)
    except ValidationError as error:
        # Built by hand, because the default text has the values, such as tokens.
        first = error.errors(include_url=False, include_context=False, include_input=False)[0]
        where = ".".join(str(part) for part in first["loc"][1:])
        what = first["msg"].removeprefix("Value error, ")
        raise InvalidError(f"{where}: {what}" if where else what) from None


class Exporters:
    def __init__(
        self, database: Engine, write: Writer, outbox: Outbox, vault: Vault, *, local_only: bool
    ) -> None:
        self._local_only = local_only
        self._database = database
        self._write = write
        self._outbox = outbox
        self._vault = vault
        with DbSession(database) as db:
            self._refresh(db)

    def _refresh(self, db: DbSession) -> None:
        rows = db.exec(select(Exporter).where(col(Exporter.enabled).is_(True))).all()
        self._outbox.want(frozenset(Subject(name) for row in rows for name in row.subjects))

    def all(self) -> list[Exporter]:
        with DbSession(self._database) as db:
            return list(db.exec(select(Exporter).order_by(col(Exporter.created_at))))

    def get(self, exporter_id: str) -> Exporter:
        with DbSession(self._database) as db:
            exporter = db.get(Exporter, exporter_id)
            if exporter is None:
                raise NotFoundError
            return exporter

    def config(self, exporter: Exporter) -> AnyConfig:
        text = self._vault.decrypt(exporter.config_encrypted, f"exporter:{exporter.id}")
        return config_adapter.validate_json(text)

    def _encrypt(self, exporter_id: str, config: AnyConfig) -> bytes:
        return self._vault.encrypt(config.model_dump_json(), f"exporter:{exporter_id}")

    def _apply(self, db: DbSession, exporter: Exporter, plan: Plan, config: AnyConfig) -> None:
        away = config.computer is not None and not is_here(config.computer)
        if plan.enabled and self._local_only and away:
            raise InvalidError(LOCKED)
        taken = select(Exporter).where(Exporter.name == plan.name, Exporter.id != exporter.id)
        with db.no_autoflush:
            if db.exec(taken).first():
                raise ConflictError("There is already an exporter with this name.")
        if plan.enabled and not exporter.enabled:
            # What happened while it was off is not sent later.
            exporter.position = last_id(db)
        exporter.name = plan.name
        exporter.type = ExporterType(config.type)
        exporter.config_encrypted = self._encrypt(exporter.id, config)
        exporter.enabled = plan.enabled
        exporter.subjects = sorted(plan.subjects)
        exporter.min_severity = plan.min_severity
        exporter.include_excerpts = plan.include_excerpts
        db.add(exporter)
        db.flush()
        self._refresh(db)

    @staticmethod
    def _said(plan: Plan, config: AnyConfig) -> dict[str, Any]:
        return {
            "name": plan.name,
            "type": config.type,
            "sends_to": config.target,
            "enabled": plan.enabled,
            "subjects": sorted(plan.subjects),
            "min_severity": plan.min_severity,
            "include_excerpts": plan.include_excerpts,
            "insecure": getattr(config, "insecure", False),
        }

    def create(self, plan: Plan, *, actor: str) -> str:
        config = _parse(plan.config)
        with self._write() as db:
            exporter = Exporter(
                name=plan.name, type=ExporterType(config.type), config_encrypted=b"", enabled=False
            )
            self._apply(db, exporter, plan, config)
            audit.record(
                db, actor, "exporter.create", f"exporter:{exporter.id}", **self._said(plan, config)
            )
            return exporter.id

    def update(self, exporter_id: str, plan: Plan, *, actor: str) -> None:
        with self._write() as db:
            exporter = db.get(Exporter, exporter_id)
            if exporter is None:
                raise NotFoundError
            try:
                before = self.config(exporter)
            except WrongKeyError:
                config = _parse(plan.config)  # everything has to be entered again
            else:
                config = self._merge(before, plan.config)
            self._apply(db, exporter, plan, config)
            audit.record(
                db, actor, "exporter.update", f"exporter:{exporter_id}", **self._said(plan, config)
            )

    @staticmethod
    def _merge(before: AnyConfig, given: dict[str, Any]) -> AnyConfig:
        if given.get("type", before.type) != before.type:
            raise InvalidError("type: cannot be changed")
        config = _parse({**json.loads(before.model_dump_json()), **given})
        moved = any(getattr(config, name, None) != getattr(before, name, None) for name in _WHERE)
        protection = getattr(config, "insecure", False) and not getattr(before, "insecure", False)
        # Nobody can read the credentials back. Sending them to another place would be a way.
        kept = [name for name in before.secrets_set() if name != "url" and name not in given]
        if (moved or protection) and kept:
            raise InvalidError(f"{kept[0]}: enter this again, because the destination changes")
        return config

    def delete(self, exporter_id: str, *, actor: str) -> None:
        with self._write() as db:
            exporter = db.get(Exporter, exporter_id)
            if exporter is None:
                raise NotFoundError
            db.delete(exporter)
            db.flush()
            self._refresh(db)
            audit.record(
                db, actor, "exporter.delete", f"exporter:{exporter_id}", name=exporter.name
            )

    def note_test(self, exporter: Exporter, error: str | None, *, actor: str) -> None:
        with self._write() as db:
            audit.record(
                db,
                actor,
                "exporter.test",
                f"exporter:{exporter.id}",
                name=exporter.name,
                result=error or "delivered",
            )

    # --- Delivery

    def waiting(self, position: int, limit: int) -> list[Outgoing]:
        with DbSession(self._database) as db:
            return list(
                db.exec(
                    select(Outgoing)
                    .where(col(Outgoing.id) > position)
                    .order_by(col(Outgoing.id))
                    .limit(limit)
                )
            )

    def count_waiting(self, exporters: Sequence[Exporter]) -> dict[str, int]:
        with DbSession(self._database) as db:
            return {
                exporter.id: db.exec(
                    select(func.count()).where(
                        col(Outgoing.id) > exporter.position,
                        col(Outgoing.subject).in_(exporter.subjects),
                    )
                ).one()
                if exporter.enabled
                else 0
                for exporter in exporters
            }

    def advance(self, exporter_id: str, position: int, *, lost: int = 0, sent: bool) -> None:
        """Note that everything up to ``position`` is dealt with."""
        with self._write() as db:
            exporter = db.get(Exporter, exporter_id)
            if exporter is None or position <= exporter.position:
                return
            exporter.position = position
            exporter.lost += lost
            if sent:
                exporter.sent_at = now()
            db.add(exporter)
            db.flush()
            self.clean_up(db)

    @staticmethod
    def clean_up(db: DbSession) -> None:
        done = select(func.min(Exporter.position)).where(col(Exporter.enabled).is_(True))
        clean_up(db, db.exec(done).one())
