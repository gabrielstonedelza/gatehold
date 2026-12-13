"""Whether there is an AI analyst, and which. Off, and without a key, until somebody sets it up."""

from dataclasses import dataclass

from sqlalchemy import Engine
from sqlmodel import Session as DbSession

from gatehold.store import audit
from gatehold.store.exporters import InvalidError
from gatehold.store.models import AnalystSettings, Provider
from gatehold.store.vault import Vault
from gatehold.store.writer import Writer


@dataclass(frozen=True)
class AnalystPlan:
    provider: Provider
    model: str
    key: str | None
    """If not given, the stored one is kept."""
    enabled: bool
    include_content: bool


class AnalystStore:
    def __init__(self, database: Engine, write: Writer, vault: Vault) -> None:
        self._database = database
        self._write = write
        self._vault = vault

    def get(self) -> AnalystSettings | None:
        with DbSession(self._database) as db:
            return db.get(AnalystSettings, 1)

    def key(self, settings: AnalystSettings) -> str:
        return self._vault.decrypt(settings.key_encrypted, f"analyst:{settings.provider}")

    def configure(self, plan: AnalystPlan, *, actor: str) -> None:
        with self._write() as db:
            settings = db.get(AnalystSettings, 1)
            if plan.key is not None:
                encrypted = self._vault.encrypt(plan.key, f"analyst:{plan.provider}")
            elif settings is None or settings.provider is not plan.provider:
                raise InvalidError("key: enter the key of this provider")
            else:
                encrypted = settings.key_encrypted
            if settings is None:
                settings = AnalystSettings(
                    provider=plan.provider, model=plan.model, key_encrypted=encrypted
                )
            settings.provider = plan.provider
            settings.model = plan.model
            settings.key_encrypted = encrypted
            settings.enabled = plan.enabled
            settings.include_content = plan.include_content
            db.add(settings)
            audit.record(
                db,
                actor,
                "analyst.configure",
                "analyst",
                provider=plan.provider,
                model=plan.model,
                enabled=plan.enabled,
                include_content=plan.include_content,
                new_key=plan.key is not None,
            )

    def remove(self, *, actor: str) -> None:
        with self._write() as db:
            settings = db.get(AnalystSettings, 1)
            if settings is not None:
                db.delete(settings)
                audit.record(db, actor, "analyst.remove", "analyst")

    def note_request(
        self, target: str, task: str, *, settings: AnalystSettings, characters: int, actor: str
    ) -> None:
        with self._write() as db:
            audit.record(
                db,
                actor,
                "analyst.send",
                target,
                task=task,
                provider=settings.provider,
                model=settings.model,
                characters=characters,
            )
