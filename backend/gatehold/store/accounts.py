"""People who use Gatehold: their roles, passwords, passkeys and logins."""

import hashlib
import secrets
import threading
import time
from collections import deque
from datetime import datetime, timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy import Engine
from sqlmodel import Session as DbSession
from sqlmodel import col, delete, select

from gatehold.store import audit
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import LoginSession, Passkey, Role, User, now
from gatehold.store.writer import Writer

IDLE = timedelta(hours=12)
LONGEST = timedelta(days=7)
INVITE_VALID = timedelta(days=7)
TOUCH = timedelta(minutes=5)

MAX_FAILURES = 10
FAILURE_SECONDS = 900
MAX_TRACKED = 10_000
MAX_HASHING = 4


class ConflictError(Exception):
    """With a message for the person who asked."""


class ThrottledError(Exception):
    pass


class _Throttle:
    """Counts wrong passwords by address, whether or not there is such an account."""

    def __init__(self) -> None:
        self._failures: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def attempt(self, email: str) -> None:
        """Counts as a failure until ``succeeded`` is called, so that simultaneous attempts
        cannot get past the limit."""
        oldest = time.monotonic() - FAILURE_SECONDS
        with self._lock:
            if email not in self._failures and len(self._failures) >= MAX_TRACKED:
                self._failures = {e: t for e, t in self._failures.items() if t[-1] > oldest}
                if len(self._failures) >= MAX_TRACKED:
                    raise ThrottledError
            times = self._failures.setdefault(email, deque())
            while times and times[0] < oldest:
                times.popleft()
            if len(times) >= MAX_FAILURES:
                raise ThrottledError
            times.append(time.monotonic())

    def succeeded(self, email: str) -> None:
        with self._lock:
            self._failures.pop(email, None)


class _Passwords:
    """Argon2id. Each calculation takes 64 MB, so only a few run at once."""

    def __init__(self) -> None:
        self._hasher = PasswordHasher()
        self._slots = threading.BoundedSemaphore(MAX_HASHING)
        self._nobody = self._hasher.hash(secrets.token_hex())

    def _wait(self) -> None:
        if not self._slots.acquire(timeout=3):
            raise ThrottledError

    def hash(self, password: str) -> str:
        self._wait()
        try:
            return self._hasher.hash(password)
        finally:
            self._slots.release()

    def check(self, stored: str | None, password: str) -> bool:
        """Takes as long if there is no such account, so that the time does not give that away."""
        self._wait()
        try:
            return self._hasher.verify(stored or self._nobody, password) and stored is not None
        except (VerificationError, InvalidHashError):
            return False
        finally:
            self._slots.release()


def _digest(token: str) -> str:
    # These tokens are long and random, so a fast hash is enough.
    return hashlib.sha256(token.encode()).hexdigest()


def normalize(email: str) -> str:
    return email.strip().lower()


class Accounts:
    def __init__(self, database: Engine, write: Writer) -> None:
        self._database = database
        self._write = write
        self._throttle = _Throttle()
        self._passwords = _Passwords()

    # --- People

    def exist(self) -> bool:
        with DbSession(self._database) as db:
            return db.exec(select(User.id)).first() is not None

    def everyone(self) -> list[User]:
        with DbSession(self._database) as db:
            return list(db.exec(select(User).order_by(User.email)))

    def set_up(self, email: str, password: str) -> User:
        """Create the first account, an administrator."""
        hashed = self._passwords.hash(password)
        with self._write() as db:
            if db.exec(select(User.id)).first() is not None:
                raise ConflictError("Gatehold is already set up.")
            user = User(email=normalize(email), role=Role.ADMIN, password_hash=hashed)
            db.add(user)
            audit.record(db, user.email, "user.setup", f"user:{user.id}", email=user.email)
            db.flush()
            db.expunge(user)
        return user

    def create(self, email: str, role: Role, *, actor: str) -> tuple[User, str]:
        """Returns the code with which the person sets a password."""
        email = normalize(email)
        with self._write() as db:
            if db.exec(select(User.id).where(User.email == email)).first() is not None:
                raise ConflictError("There is already an account with this address.")
            user = User(email=email, role=role)
            code = self._set_invite(user)
            db.add(user)
            audit.record(db, actor, "user.create", f"user:{user.id}", email=email, role=role.value)
            db.flush()
            db.expunge(user)
        return user, code

    @staticmethod
    def _set_invite(user: User) -> str:
        code = secrets.token_urlsafe(32)
        user.invite_hash = _digest(code)
        user.invite_expires = now() + INVITE_VALID
        return code

    def invite(self, user_id: str, *, actor: str) -> tuple[User, str]:
        """A new code for someone who cannot log in any more."""
        with self._write() as db:
            user = db.get(User, user_id)
            if user is None:
                raise NotFoundError
            if not user.active:
                raise ConflictError("This account is switched off.")
            code = self._set_invite(user)
            db.add(user)
            audit.record(db, actor, "user.invite", f"user:{user.id}", email=user.email)
            db.flush()
            db.expunge(user)
        return user, code

    def accept(self, code: str, password: str) -> User | None:
        """Starts the account afresh: earlier passwords, passkeys and logins stop working."""
        with DbSession(self._database) as db:
            if self._invited(db, code) is None:
                return None
        hashed = self._passwords.hash(password)
        with self._write() as db:
            user = self._invited(db, code)
            if user is None:
                return None
            user.password_hash = hashed
            user.invite_hash = user.invite_expires = None
            db.add(user)
            db.exec(delete(Passkey).where(col(Passkey.user_id) == user.id))
            self._end_sessions(db, user.id)
            audit.record(db, user.email, "user.accept_invite", f"user:{user.id}")
            db.flush()
            db.expunge(user)
        self._throttle.succeeded(user.email)
        return user

    @staticmethod
    def _invited(db: DbSession, code: str) -> User | None:
        user = db.exec(select(User).where(User.invite_hash == _digest(code))).first()
        if user is None or not user.active or not user.invite_expires:
            return None
        return user if user.invite_expires > now() else None

    def update(self, user_id: str, *, role: Role | None, active: bool | None, actor: str) -> User:
        with self._write() as db:
            user = db.get(User, user_id)
            if user is None:
                raise NotFoundError
            was_admin = user.active and user.role is Role.ADMIN
            changes: dict[str, object] = {}
            if role is not None and role is not user.role:
                user.role = role
                changes["role"] = role.value
            if active is not None and active is not user.active:
                user.active = active
                changes["active"] = active
            if was_admin and not (user.active and user.role is Role.ADMIN):
                others = select(User.id).where(
                    User.role == Role.ADMIN, col(User.active).is_(True), User.id != user.id
                )
                if db.exec(others).first() is None:
                    raise ConflictError("This is the only administrator.")
            if not user.active:
                user.invite_hash = user.invite_expires = None
                self._end_sessions(db, user.id)
            db.add(user)
            if changes:
                audit.record(
                    db, actor, "user.update", f"user:{user.id}", email=user.email, **changes
                )
            db.flush()
            db.expunge(user)
        return user

    # --- Passwords

    def check_password(self, email: str, password: str) -> User | None:
        email = normalize(email)
        self._throttle.attempt(email)
        with DbSession(self._database) as db:
            user = db.exec(select(User).where(User.email == email)).first()
        right = self._passwords.check(user.password_hash if user else None, password)
        if not right or user is None or not user.active:
            return None
        self._throttle.succeeded(email)
        return user

    def set_password(self, user: User, password: str, *, keep: str) -> None:
        """Also ends all other logins than ``keep``."""
        hashed = self._passwords.hash(password)
        with self._write() as db:
            stored = db.get(User, user.id)
            if stored is None:
                raise NotFoundError
            stored.password_hash = hashed
            db.add(stored)
            self._end_sessions(db, user.id, keep=keep)
            audit.record(db, user.email, "user.set_password", f"user:{user.id}")

    # --- Logins

    @staticmethod
    def _end_sessions(db: DbSession, user_id: str, keep: str = "") -> None:
        db.exec(
            delete(LoginSession).where(
                col(LoginSession.user_id) == user_id, col(LoginSession.token_hash) != keep
            )
        )

    def log_in(self, user: User, method: str) -> str:
        """Returns the token that identifies the login from now on."""
        token = secrets.token_urlsafe(32)
        with self._write() as db:
            stored = db.get(User, user.id)
            if stored is None or not stored.active:  # switched off a moment ago
                raise ConflictError("This account is switched off.")
            db.exec(delete(LoginSession).where(col(LoginSession.created_at) < now() - LONGEST))
            db.exec(delete(LoginSession).where(col(LoginSession.used_at) < now() - IDLE))
            db.add(LoginSession(token_hash=_digest(token), user_id=user.id))
            audit.record(db, user.email, "user.login", f"user:{user.id}", method=method)
        return token

    def find_login(self, token: str, *, touch: bool = True) -> tuple[User, LoginSession] | None:
        """``touch`` counts as use, which keeps the login from expiring."""
        time_now = now()
        with DbSession(self._database) as db:
            login = db.get(LoginSession, _digest(token))
            if (
                login is None
                or login.used_at < time_now - IDLE
                or login.created_at < time_now - LONGEST
            ):
                return None
            user = db.get(User, login.user_id)
            if user is None or not user.active:
                return None
            db.expunge_all()
        if touch and login.used_at < time_now - TOUCH:
            with self._write() as db:
                if stored := db.get(LoginSession, login.token_hash):
                    stored.used_at = time_now
                    db.add(stored)
        return user, login

    def log_out(self, login: LoginSession) -> None:
        with self._write() as db:
            db.exec(delete(LoginSession).where(col(LoginSession.token_hash) == login.token_hash))

    # --- Passkeys

    def passkeys(self, user_id: str) -> list[Passkey]:
        with DbSession(self._database) as db:
            return list(
                db.exec(
                    select(Passkey)
                    .where(Passkey.user_id == user_id)
                    .order_by(col(Passkey.created_at))
                )
            )

    def find_passkey(self, passkey_id: str) -> tuple[Passkey, User] | None:
        with DbSession(self._database) as db:
            passkey = db.get(Passkey, passkey_id)
            user = db.get(User, passkey.user_id) if passkey else None
            db.expunge_all()
        return (passkey, user) if passkey and user and user.active else None

    def add_passkey(self, user: User, passkey: Passkey) -> None:
        with self._write() as db:
            if db.get(Passkey, passkey.id) is not None:
                raise ConflictError("This passkey is already registered.")
            db.add(passkey)
            audit.record(db, user.email, "user.add_passkey", f"user:{user.id}", name=passkey.name)
            db.flush()
            db.expunge(passkey)

    def used_passkey(self, passkey_id: str, sign_count: int, at: datetime) -> None:
        with self._write() as db:
            if passkey := db.get(Passkey, passkey_id):
                passkey.sign_count = sign_count
                passkey.used_at = at
                db.add(passkey)

    def delete_passkey(self, user: User, passkey_id: str) -> None:
        with self._write() as db:
            passkey = db.get(Passkey, passkey_id)
            stored = db.get(User, user.id)
            if passkey is None or passkey.user_id != user.id or stored is None:
                raise NotFoundError
            if stored.password_hash is None and len(self.passkeys(user.id)) == 1:
                raise ConflictError("Set a password first. This is your only way to log in.")
            db.delete(passkey)
            audit.record(
                db, user.email, "user.delete_passkey", f"user:{user.id}", name=passkey.name
            )
