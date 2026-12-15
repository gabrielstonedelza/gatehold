"""Temporary access (addendum 01, A8): an extra allow rule for an agent, for a while."""

from collections.abc import Callable
from datetime import datetime, timedelta
from fnmatch import fnmatchcase

from sqlalchemy import Engine
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.control import Effect
from gatehold.policy.profile import Rule
from gatehold.store import audit
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import Agent, Grant, McpServer, now
from gatehold.store.writer import Writer

SHORTEST = timedelta(minutes=15)
LONGEST = timedelta(days=7)


class GrantError(ValueError):
    """The grant cannot be made as asked."""


class RevokedError(Exception):
    pass


def rule_of(grant: Grant) -> Rule:
    return Rule.model_validate({**grant.rule, "id": f"grant:{grant.id}"})


def active(grant: Grant, moment: datetime) -> bool:
    return grant.revoked_at is None and grant.starts_at <= moment < grant.expires_at


class Grants:
    def __init__(
        self, database: Engine, write: Writer, changed: Callable[[], None] = lambda: None
    ) -> None:
        """``changed`` is called after a grant was made or revoked."""
        self._database = database
        self._write = write
        self._changed = changed

    def create(
        self,
        agent_id: str,
        rule: Rule,
        duration: timedelta,
        reason: str,
        *,
        actor: str,
        approval_request_id: str | None = None,
    ) -> Grant:
        reason = reason.strip()
        if not reason:
            raise GrantError("a reason is required")
        if not SHORTEST <= duration <= LONGEST:
            raise GrantError("a grant lasts from 15 minutes to 7 days")
        given = rule.model_dump(mode="json", exclude_none=True, exclude={"id"})
        given["effect"] = Effect.ALLOW.value
        Rule.model_validate(given)
        with self._write() as db:
            if db.get(Agent, agent_id) is None:
                raise NotFoundError("agent")
            start = now()
            grant = Grant(
                agent_id=agent_id,
                rule=given,
                starts_at=start,
                expires_at=start + duration,
                reason=reason,
                approved_by=actor,
                approval_request_id=approval_request_id,
            )
            db.add(grant)
            audit.record(
                db,
                actor,
                "grant.create",
                f"grant:{grant.id}",
                agent=agent_id,
                rule=given,
                minutes=int(duration.total_seconds() // 60),
                reason=reason,
            )
            db.flush()
            db.expunge(grant)
        self._changed()
        return grant

    def revoke(self, grant_id: str, *, actor: str) -> Grant:
        with self._write() as db:
            grant = db.get(Grant, grant_id)
            if grant is None:
                raise NotFoundError("grant")
            if grant.revoked_at is not None or grant.expires_at <= now():
                raise RevokedError
            grant.revoked_at, grant.revoked_by = now(), actor
            db.add(grant)
            audit.record(db, actor, "grant.revoke", f"grant:{grant.id}", agent=grant.agent_id)
            db.flush()
            db.expunge(grant)
        self._changed()
        return grant

    def of(self, agent_id: str, *, past: bool = False, limit: int = 200) -> list[Grant]:
        """Newest first. Only those that are or will be in force, unless ``past``."""
        query = select(Grant).where(Grant.agent_id == agent_id)
        if not past:
            query = query.where(col(Grant.revoked_at).is_(None), Grant.expires_at > now())
        with DbSession(self._database) as db:
            return list(db.exec(query.order_by(col(Grant.starts_at).desc()).limit(limit)))

    @staticmethod
    def for_server(db: DbSession, server_id: str) -> dict[str, list[Grant]]:
        """Grants in force or to come whose rule can apply to this server, by agent."""
        server = db.get(McpServer, server_id)
        names = {server_id.lower(), *([server.name.lower()] if server else [])}
        found: dict[str, list[Grant]] = {}
        for grant in db.exec(
            select(Grant).where(col(Grant.revoked_at).is_(None), Grant.expires_at > now())
        ):
            pattern = str(grant.rule.get("server", "*")).lower()
            if any(fnmatchcase(name, pattern) for name in names):
                found.setdefault(grant.agent_id, []).append(grant)
        return found
