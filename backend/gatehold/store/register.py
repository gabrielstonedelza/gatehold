"""The agent register: who answers for each agent, and why it exists (addendum 01, A7)."""

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Engine
from sqlmodel import Session as DbSession
from sqlmodel import select

from gatehold.control import RiskLevel
from gatehold.store import audit
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import Agent, AgentRegister, User, now
from gatehold.store.writer import Writer

REVIEW_DAYS = {
    RiskLevel.LOW: 365,
    RiskLevel.MEDIUM: 180,
    RiskLevel.HIGH: 90,
    RiskLevel.CRITICAL: 30,
}
"""How long until the next review, by risk, unless a date is given."""


class OwnerError(ValueError):
    """The owner must be an active account."""


class Register:
    def __init__(self, database: Engine, write: Writer) -> None:
        self._database = database
        self._write = write

    @staticmethod
    def _entry(db: DbSession, agent_id: str) -> AgentRegister:
        if db.get(Agent, agent_id) is None:
            raise NotFoundError
        return db.get(AgentRegister, agent_id) or AgentRegister(agent_id=agent_id)

    def get(self, agent_id: str) -> tuple[AgentRegister, User | None]:
        with DbSession(self._database) as db:
            entry = self._entry(db, agent_id)
            owner = db.get(User, entry.owner_user_id) if entry.owner_user_id else None
            return entry, owner

    def everyone(self) -> dict[str, tuple[AgentRegister, User | None]]:
        with DbSession(self._database) as db:
            users = {user.id: user for user in db.exec(select(User))}
            return {
                entry.agent_id: (entry, users.get(entry.owner_user_id or ""))
                for entry in db.exec(select(AgentRegister))
            }

    def set(self, agent_id: str, change: dict[str, Any], *, actor: str) -> None:
        """``change`` has the register's fields. Without a review date, one follows from the
        risk level."""
        with self._write() as db:
            entry = self._entry(db, agent_id)
            owner_id = change.get("owner_user_id")
            if owner_id is not None:
                owner = db.get(User, owner_id)
                if owner is None or not owner.active:
                    raise OwnerError
            due: datetime | None = change.get("review_due_at")
            risk = change.get("risk_level")
            if due is None and risk is not None:
                due = entry.review_due_at or now() + timedelta(days=REVIEW_DAYS[RiskLevel(risk)])
            entry.sqlmodel_update({**change, "review_due_at": due})
            db.add(entry)
            detail = {k: v.isoformat() if isinstance(v, datetime) else v for k, v in change.items()}
            audit.record(db, actor, "register.set", f"agent:{agent_id}", **detail)

    def reviewed(self, agent_id: str, *, actor: str) -> None:
        """The agent was reviewed today. The next review is due according to its risk."""
        with self._write() as db:
            entry = self._entry(db, agent_id)
            entry.last_reviewed_at = now()
            days = REVIEW_DAYS[entry.risk_level or RiskLevel.MEDIUM]
            entry.review_due_at = now() + timedelta(days=days)
            db.add(entry)
            audit.record(db, actor, "register.reviewed", f"agent:{agent_id}")
