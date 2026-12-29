"""People who use Gatehold: their roles, passwords, second factors and logins."""

import contextlib
import hashlib
import secrets
import threading
import time
from collections import deque
from datetime import datetime, timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy import Engine
from sqlalchemy.exc import OperationalError
from sqlmodel import Session as DbSession
from sqlmodel import col, delete, select

from gatehold import totp
from gatehold.look import Look
from gatehold.store import audit
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import LoginSession, Passkey, RecoveryCode, Role, User, now
from gatehold.store.vault import Vault
from gatehold.store.writer import Writer

INVITE_VALID = timedelta(hours=24)

ADDRESS_FAILURES = 20
"""Wrong passwords or codes from one network address, in ``FAILURE_SECONDS``."""
FAILURE_SECONDS = 900
LOCK_AFTER = 5
"""Wrong passwords or codes in a row before an account is locked for a minute. Each further one
doubles the time, up to ``LONGEST_LOCK``."""
LONGEST_LOCK = timedelta(hours=1)
MAX_TRACKED = 10_000
MAX_HASHING = 4
RECOVERY_CODES = 10


class ConflictError(Exception):
    """With a message for the person who asked."""


class ThrottledError(Exception):
    pass


class LockedError(Exception):
    def __init__(self, until: datetime) -> None:
        super().__init__(until)
        self.until = until


class _Throttle:
    """Counts failures by network address, whether or not the account exists."""

    def __init__(self) -> None:
        self._failures: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def attempt(self, key: str) -> None:
        """Counts as a failure until ``succeeded`` is called, so that simultaneous attempts
        cannot get past the limit."""
        oldest = time.monotonic() - FAILURE_SECONDS
        with self._lock:
            if key not in self._failures and len(self._failures) >= MAX_TRACKED:
                self._failures = {k: t for k, t in self._failures.items() if t and t[-1] > oldest}
                if len(self._failures) >= MAX_TRACKED:
                    raise ThrottledError
            times = self._failures.setdefault(key, deque())
            while times and times[0] < oldest:
                times.popleft()
            if len(times) >= ADDRESS_FAILURES:
                raise ThrottledError
            times.append(time.monotonic())

    def succeeded(self, key: str) -> None:
        with self._lock:
            times = self._failures.get(key)
            if times:
                times.pop()  # the attempt that just succeeded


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


def digest(token: str) -> str:
    # These tokens are long and random, so a fast hash is enough.
    return hashlib.sha256(token.encode()).hexdigest()


def normalize(email: str) -> str:
    return email.strip().lower()


def _recovery_code() -> str:
    letters = secrets.token_hex(6)
    return f"{letters[:4]}-{letters[4:8]}-{letters[8:]}"


def _same_code(code: str) -> str:
    return "".join(code.lower().split()).replace("-", "")


class Accounts:
    def __init__(
        self,
        database: Engine,
        write: Writer,
        vault: Vault,
        *,
        idle: timedelta = timedelta(minutes=30),
        longest: timedelta = timedelta(hours=12),
    ) -> None:
        self._database = database
        self._write = write
        self._vault = vault
        self.idle = idle
        self.longest = longest
        self._throttle = _Throttle()
        self._passwords = _Passwords()
        self._exist = False

    @property
    def _touch(self) -> timedelta:
        """How often use is written down. Coarse, because each time is a write."""
        return min(timedelta(minutes=5), self.idle / 6)

    # --- People

    def exist(self) -> bool:
        """Asked with every request. Once true, always true: accounts are switched off, not
        deleted."""
        if not self._exist:
            with DbSession(self._database) as db:
                self._exist = db.exec(select(User.id)).first() is not None
        return self._exist

    def everyone(self) -> list[User]:
        with DbSession(self._database) as db:
            return list(db.exec(select(User).order_by(User.email)))

    def get(self, user_id: str) -> User | None:
        with DbSession(self._database) as db:
            user = db.get(User, user_id)
            db.expunge_all()
        return user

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
        user.invite_hash = digest(code)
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

    def reset(self, email: str, *, actor: str) -> tuple[User, str]:
        """For an administrator who cannot log in: unlocks the account, switches it on and makes
        a new invitation. Only from the server's own shell."""
        with self._write() as db:
            user = db.exec(select(User).where(User.email == normalize(email))).first()
            if user is None:
                raise NotFoundError
            user.active = True
            user.failures, user.locked_until = 0, None
            code = self._set_invite(user)
            db.add(user)
            audit.record(db, actor, "user.reset", f"user:{user.id}", email=user.email)
            db.flush()
            db.expunge(user)
        return user, code

    def accept(self, code: str, password: str) -> User | None:
        """Starts the account afresh: earlier passwords, second factors and logins stop
        working."""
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
            user.totp_secret_encrypted = user.totp_confirmed_at = user.totp_last_step = None
            user.failures, user.locked_until = 0, None
            db.add(user)
            db.exec(delete(Passkey).where(col(Passkey.user_id) == user.id))
            db.exec(delete(RecoveryCode).where(col(RecoveryCode.user_id) == user.id))
            self._end_sessions(db, user.id)
            audit.record(db, user.email, "user.accept_invite", f"user:{user.id}")
            db.flush()
            db.expunge(user)
        return user

    @staticmethod
    def _invited(db: DbSession, code: str) -> User | None:
        user = db.exec(select(User).where(User.invite_hash == digest(code))).first()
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

    # --- Wrong guesses

    def _begin(self, address: str, user: User | None) -> None:
        self._throttle.attempt(address)
        if user and user.locked_until and user.locked_until > now():
            raise LockedError(user.locked_until)

    def failed(self, user: User | None, address: str, method: str) -> None:
        """Counts a wrong password or code against the account, and locks it if there were too
        many in a row."""
        if user is None:
            return
        with self._write() as db:
            stored = db.get(User, user.id)
            if stored is None:
                return
            stored.failures += 1
            detail: dict[str, object] = {"method": method, "address": address}
            if stored.failures >= LOCK_AFTER:
                minutes = 2 ** min(stored.failures - LOCK_AFTER, 10)
                stored.locked_until = now() + min(timedelta(minutes=minutes), LONGEST_LOCK)
                detail["locked_until"] = stored.locked_until.isoformat()
            db.add(stored)
            audit.record(db, stored.email, "user.login_failed", f"user:{stored.id}", **detail)

    def not_a_failure(self, address: str) -> None:
        self._throttle.succeeded(address)

    def succeeded(self, user: User, address: str) -> None:
        self._throttle.succeeded(address)
        if user.failures or user.locked_until:
            with self._write() as db:
                if stored := db.get(User, user.id):
                    stored.failures, stored.locked_until = 0, None
                    db.add(stored)

    # --- Passwords

    def _find(self, email: str) -> User | None:
        with DbSession(self._database) as db:
            user = db.exec(select(User).where(User.email == normalize(email))).first()
            db.expunge_all()
        return user

    def check_password(self, email: str, password: str, address: str) -> User | None:
        """The account, if the password is right. A second factor may still be needed: call
        ``succeeded`` once everything was checked."""
        user = self._find(email)
        self._begin(address, user)
        right = self._passwords.check(user.password_hash if user else None, password)
        if not right or user is None or not user.active:
            self.failed(user, address, "password")
            return None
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

    def set_look(self, user_id: str, look: Look | None) -> None:
        """Not audited: it is only how things look for this person."""
        with self._write() as db:
            stored = db.get(User, user_id)
            if stored is None:
                raise NotFoundError
            stored.look = look.dumps() if look else None
            db.add(stored)

    # --- Second factors

    def has_second_factor(self, user: User) -> bool:
        """A passkey, or a confirmed authenticator app. Accounts with a password need one."""
        if user.totp_confirmed_at is not None:
            return True
        with DbSession(self._database) as db:
            return db.exec(select(Passkey.id).where(Passkey.user_id == user.id)).first() is not None

    def start_totp(self, user: User) -> str:
        """A new secret for an authenticator app. It counts once a code from it was entered."""
        secret = totp.new_secret()
        encrypted = self._vault.encrypt(secret, f"totp {user.id}")
        with self._write() as db:
            stored = db.get(User, user.id)
            if stored is None:
                raise NotFoundError
            if stored.totp_confirmed_at is not None:
                raise ConflictError("An authenticator app is already set up. Remove it first.")
            stored.totp_secret_encrypted = encrypted
            db.add(stored)
        return secret

    def confirm_totp(self, user: User, code: str) -> list[str] | None:
        """Recovery codes, if this was the first second factor and the code is right. An empty
        list if there were codes already, nothing if the code is wrong."""
        with self._write() as db:
            stored = db.get(User, user.id)
            if stored is None or stored.totp_secret_encrypted is None:
                raise ConflictError("Start setting up an authenticator app first.")
            if stored.totp_confirmed_at is not None:
                raise ConflictError("An authenticator app is already set up.")
            secret = self._vault.decrypt(stored.totp_secret_encrypted, f"totp {user.id}")
            step = totp.match(secret, code, None)
            if step is None:
                return None
            stored.totp_confirmed_at, stored.totp_last_step = now(), step
            db.add(stored)
            audit.record(db, stored.email, "user.add_totp", f"user:{stored.id}")
            has_codes = db.exec(
                select(RecoveryCode.id).where(RecoveryCode.user_id == user.id)
            ).first()
            return [] if has_codes else self._replace_codes(db, stored)

    def remove_totp(self, user: User) -> None:
        with self._write() as db:
            stored = db.get(User, user.id)
            if stored is None or stored.totp_confirmed_at is None:
                raise NotFoundError
            passkey = db.exec(select(Passkey.id).where(Passkey.user_id == user.id)).first()
            if stored.password_hash is not None and passkey is None:
                raise ConflictError(
                    "Add a passkey first. Accounts with a password need one of them."
                )
            stored.totp_secret_encrypted = stored.totp_confirmed_at = None
            stored.totp_last_step = None
            db.add(stored)
            audit.record(db, stored.email, "user.remove_totp", f"user:{stored.id}")

    def check_code(self, user: User, code: str, address: str, *, recovery: bool = True) -> bool:
        """A code from the authenticator app, or a recovery code, which is then used up."""
        with self._write() as db:
            stored = db.get(User, user.id)
            if stored is None:
                return False
            if stored.totp_secret_encrypted is not None and stored.totp_confirmed_at is not None:
                secret = self._vault.decrypt(stored.totp_secret_encrypted, f"totp {user.id}")
                step = totp.match(secret, code, stored.totp_last_step)
                if step is not None:
                    stored.totp_last_step = step
                    db.add(stored)
                    return True
            if recovery and len(_same_code(code)) == 12:
                found = db.exec(
                    select(RecoveryCode).where(
                        RecoveryCode.user_id == user.id,
                        RecoveryCode.code_hash == digest(_same_code(code)),
                        col(RecoveryCode.used_at).is_(None),
                    )
                ).first()
                if found is not None:
                    found.used_at = now()
                    db.add(found)
                    audit.record(db, stored.email, "user.use_recovery_code", f"user:{stored.id}")
                    return True
        self.failed(user, address, "code")
        return False

    def begin_code(self, user: User, address: str) -> None:
        """Before a code is checked on its own, as for proving one's identity again."""
        self._begin(address, self.get(user.id))

    def first_recovery_codes(self, user: User) -> list[str]:
        """Once someone has a second factor. Empty if there are codes already."""
        with self._write() as db:
            stored = db.get(User, user.id)
            if stored is None:
                raise NotFoundError
            has = db.exec(select(RecoveryCode.id).where(RecoveryCode.user_id == user.id)).first()
            return [] if has else self._replace_codes(db, stored)

    def new_recovery_codes(self, user: User) -> list[str]:
        with self._write() as db:
            stored = db.get(User, user.id)
            if stored is None:
                raise NotFoundError
            codes = self._replace_codes(db, stored)
            audit.record(db, stored.email, "user.new_recovery_codes", f"user:{stored.id}")
        return codes

    def recovery_codes_left(self, user: User) -> int:
        with DbSession(self._database) as db:
            return len(
                db.exec(
                    select(RecoveryCode.id).where(
                        RecoveryCode.user_id == user.id, col(RecoveryCode.used_at).is_(None)
                    )
                ).all()
            )

    @staticmethod
    def _replace_codes(db: DbSession, user: User) -> list[str]:
        db.exec(delete(RecoveryCode).where(col(RecoveryCode.user_id) == user.id))
        codes = [_recovery_code() for _ in range(RECOVERY_CODES)]
        for code in codes:
            db.add(RecoveryCode(user_id=user.id, code_hash=digest(_same_code(code))))
        return codes

    # --- Logins

    @staticmethod
    def _end_sessions(db: DbSession, user_id: str, keep: str = "") -> None:
        db.exec(
            delete(LoginSession).where(
                col(LoginSession.user_id) == user_id, col(LoginSession.token_hash) != keep
            )
        )

    def log_in(self, user: User, method: str, *, stepped_up: bool = False) -> str:
        """Returns the token that identifies the login from now on. Logging in with a passkey or
        a code counts as proving one's identity again."""
        token = secrets.token_urlsafe(32)
        with self._write() as db:
            stored = db.get(User, user.id)
            if stored is None or not stored.active:  # switched off a moment ago
                raise ConflictError("This account is switched off.")
            db.exec(delete(LoginSession).where(col(LoginSession.created_at) < now() - self.longest))
            db.exec(delete(LoginSession).where(col(LoginSession.used_at) < now() - self.idle))
            db.add(
                LoginSession(
                    token_hash=digest(token),
                    user_id=user.id,
                    stepped_up_at=now() if stepped_up else None,
                )
            )
            audit.record(db, user.email, "user.login", f"user:{user.id}", method=method)
        return token

    def find_login(self, token: str, *, touch: bool = True) -> tuple[User, LoginSession] | None:
        """``touch`` counts as use, which keeps the login from expiring."""
        time_now = now()
        with DbSession(self._database) as db:
            login = db.get(LoginSession, digest(token))
            if (
                login is None
                or login.used_at < time_now - self.idle
                or login.created_at < time_now - self.longest
            ):
                return None
            user = db.get(User, login.user_id)
            if user is None or not user.active:
                return None
            db.expunge_all()
        if touch and login.used_at < time_now - self._touch:
            # With a full disk, the console has to open all the more: it says what is wrong.
            with contextlib.suppress(OperationalError), self._write() as db:
                if stored := db.get(LoginSession, login.token_hash):
                    stored.used_at = time_now
                    db.add(stored)
        return user, login

    def step_up(self, login: LoginSession) -> None:
        with self._write() as db:
            if stored := db.get(LoginSession, login.token_hash):
                stored.stepped_up_at = now()
                db.add(stored)

    def log_out(self, login: LoginSession) -> None:
        with self._write() as db:
            db.exec(delete(LoginSession).where(col(LoginSession.token_hash) == login.token_hash))

    def log_out_everywhere(self, user: User) -> None:
        with self._write() as db:
            self._end_sessions(db, user.id)
            audit.record(db, user.email, "user.logout_everywhere", f"user:{user.id}")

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
            others = [key for key in self.passkeys(user.id) if key.id != passkey_id]
            if not others:
                if stored.password_hash is None:
                    raise ConflictError("Set a password first. This is your only way to log in.")
                if stored.totp_confirmed_at is None:
                    raise ConflictError(
                        "Set up an authenticator app first. Accounts with a password need one "
                        "of them."
                    )
            db.delete(passkey)
            audit.record(
                db, user.email, "user.delete_passkey", f"user:{user.id}", name=passkey.name
            )
