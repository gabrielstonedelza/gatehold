"""Tokens for scripts and the command line, and enrollment tokens for agents."""

import contextlib
import secrets
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import Engine
from sqlalchemy.exc import OperationalError
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.control import TokenScope
from gatehold.proxy.conversation import make_id
from gatehold.store import audit
from gatehold.store.accounts import ConflictError, digest
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import Agent, ApiToken, EnrollmentToken, User, now
from gatehold.store.writer import Writer

API_PREFIX = "gha_"
ENROLLMENT_PREFIX = "gae_"
MAX_TOKENS = 50
"""Of each kind, per person or in all: more is a sign that something creates them in a loop."""
TOUCH = timedelta(minutes=5)


def enrolled_id(agent_name: str, token_id: str) -> str:
    """The agent's id comes from its enrollment, not from what the client calls itself."""
    return make_id(agent_name, "enrollment", token_id)


@dataclass(frozen=True)
class Enrolled:
    token_id: str
    agent_id: str
    agent_name: str
    expires_at: datetime | None


class ApiTokens:
    def __init__(self, database: Engine, write: Writer) -> None:
        self._database = database
        self._write = write

    def mine(self, user: User) -> list[ApiToken]:
        with DbSession(self._database) as db:
            return list(
                db.exec(
                    select(ApiToken)
                    .where(ApiToken.user_id == user.id, col(ApiToken.revoked_at).is_(None))
                    .order_by(col(ApiToken.created_at))
                )
            )

    def create(
        self, user: User, name: str, scope: TokenScope, expires_at: datetime | None
    ) -> tuple[ApiToken, str]:
        """Returns the token itself, which is not kept."""
        token = API_PREFIX + secrets.token_urlsafe(32)
        with self._write() as db:
            count = db.exec(
                select(ApiToken.id).where(
                    ApiToken.user_id == user.id, col(ApiToken.revoked_at).is_(None)
                )
            ).all()
            if len(count) >= MAX_TOKENS:
                raise ConflictError(f"You have {MAX_TOKENS} tokens. Revoke some first.")
            row = ApiToken(
                user_id=user.id,
                name=name,
                token_hash=digest(token),
                scopes=[scope.value],
                expires_at=expires_at,
            )
            db.add(row)
            audit.record(
                db,
                user.email,
                "token.create",
                f"token:{row.id}",
                name=name,
                scope=scope.value,
                expires_at=expires_at.isoformat() if expires_at else None,
            )
            db.flush()
            db.expunge(row)
        return row, token

    def revoke(self, user: User, token_id: str, *, actor: str) -> None:
        with self._write() as db:
            row = db.get(ApiToken, token_id)
            if row is None or row.user_id != user.id or row.revoked_at is not None:
                raise NotFoundError
            row.revoked_at = now()
            db.add(row)
            audit.record(db, actor, "token.revoke", f"token:{row.id}", name=row.name)

    def find(self, token: str) -> tuple[ApiToken, User] | None:
        if not token.startswith(API_PREFIX):
            return None
        time_now = now()
        with DbSession(self._database) as db:
            row = db.exec(select(ApiToken).where(ApiToken.token_hash == digest(token))).first()
            if row is None or row.revoked_at is not None:
                return None
            if row.expires_at is not None and row.expires_at <= time_now:
                return None
            user = db.get(User, row.user_id)
            if user is None or not user.active:
                return None
            db.expunge_all()
        if row.last_used_at is None or row.last_used_at < time_now - TOUCH:
            with contextlib.suppress(OperationalError), self._write() as db:
                if stored := db.get(ApiToken, row.id):
                    stored.last_used_at = time_now
                    db.add(stored)
        return row, user


class EnrollmentTokens:
    """Kept in memory as well, because the proxy checks one with every request."""

    def __init__(self, database: Engine, write: Writer) -> None:
        self._database = database
        self._write = write
        self._lock = threading.Lock()
        self._valid: dict[str, Enrolled] = {}
        self._agents: set[str] = set()
        self._used: set[str] = set()
        self._load()

    def _load(self) -> None:
        with DbSession(self._database) as db:
            rows = db.exec(select(EnrollmentToken)).all()
        valid = {
            row.token_hash: Enrolled(
                row.id, enrolled_id(row.agent_name, row.id), row.agent_name, row.expires_at
            )
            for row in rows
            if row.revoked_at is None
        }
        with self._lock:
            self._valid = valid
            self._agents = {enrolled_id(row.agent_name, row.id) for row in rows}

    def everything(self) -> list[EnrollmentToken]:
        with DbSession(self._database) as db:
            rows = list(db.exec(select(EnrollmentToken).order_by(col(EnrollmentToken.created_at))))
            known = set(db.exec(select(Agent.id)).all())
        for row in rows:
            agent_id = enrolled_id(row.agent_name, row.id)
            row.agent_id = agent_id if agent_id in known else None
        return rows

    def create(
        self, agent_name: str, expires_at: datetime | None, *, actor: str
    ) -> tuple[EnrollmentToken, str]:
        token = ENROLLMENT_PREFIX + secrets.token_urlsafe(32)
        with self._write() as db:
            live = db.exec(
                select(EnrollmentToken.id).where(col(EnrollmentToken.revoked_at).is_(None))
            ).all()
            if len(live) >= MAX_TOKENS * 20:
                raise ConflictError("There are too many enrollment tokens. Revoke some first.")
            row = EnrollmentToken(
                agent_name=agent_name,
                token_hash=digest(token),
                created_by=actor,
                expires_at=expires_at,
            )
            db.add(row)
            audit.record(
                db, actor, "enrollment.create", f"enrollment:{row.id}", agent_name=agent_name
            )
            db.flush()
            db.expunge(row)
        self._load()
        return row, token

    def revoke(self, token_id: str, *, actor: str) -> None:
        with self._write() as db:
            row = db.get(EnrollmentToken, token_id)
            if row is None or row.revoked_at is not None:
                raise NotFoundError
            row.revoked_at = now()
            db.add(row)
            audit.record(
                db, actor, "enrollment.revoke", f"enrollment:{row.id}", agent_name=row.agent_name
            )
        self._load()

    def find(self, token: str) -> Enrolled | None:
        if not token.startswith(ENROLLMENT_PREFIX):
            return None
        with self._lock:
            found = self._valid.get(digest(token))
        if found is None or (found.expires_at is not None and found.expires_at <= now()):
            return None
        return found

    def is_enrolled(self, agent_id: str) -> bool:
        """Whether this id belongs to an enrollment, so that nobody else may use it."""
        with self._lock:
            return agent_id in self._agents

    def was_used(self, enrolled: Enrolled) -> bool:
        with self._lock:
            return enrolled.token_id in self._used

    def used(self, enrolled: Enrolled) -> None:
        with self._lock:
            self._used.add(enrolled.token_id)
        with self._write() as db:
            row = db.get(EnrollmentToken, enrolled.token_id)
            if row is not None and row.used_at is None:
                row.used_at = now()
                db.add(row)
