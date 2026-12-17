"""Access control for the API.

People log in and are then known by a cookie. Scripts and the command line use API tokens, which
people make for themselves. The administrator token, kept in the data directory, is for getting back
in. ``gatehold wrap`` has a token of its own, which only lets it submit events and read policies.

Accounts with a password need a second factor, a passkey or an authenticator app, before they can do
anything but add one. Some changes also need the person to prove again who they are ("step-up").
"""

import secrets
import threading
import time
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated

from fastapi import Depends, HTTPException, Request, Response, status

from gatehold.config import Settings
from gatehold.control import TokenScope
from gatehold.store.accounts import Accounts, digest
from gatehold.store.models import ApiToken, LoginSession, Role, User, now
from gatehold.store.store import Store

COOKIE = "gatehold_session"
HEADER = "x-gatehold"

_RANK = {Role.VIEWER: 0, Role.ANALYST: 1, Role.ADMIN: 2}
SCOPE_ROLE = {
    TokenScope.READ: Role.VIEWER,
    TokenScope.WRITE: Role.ANALYST,
    TokenScope.ADMIN: Role.ADMIN,
}
ADMIN_TOKEN = "admin-token"  # noqa: S105 (how the audit log names it, not the token)
SETUP_SECONDS = 1800


def problem(code: int, message: str, needs: str) -> HTTPException:
    """An error that the console acts on, not only shows."""
    return HTTPException(code, {"message": message, "needs": needs})


class SetupToken:
    """Proves that whoever sets up Gatehold can read its log. Works once, for 30 minutes."""

    def __init__(self) -> None:
        self._hash = ""
        self._expires = 0.0
        self._lock = threading.Lock()

    def new(self) -> str:
        token = secrets.token_urlsafe(24)
        with self._lock:
            self._hash, self._expires = digest(token), time.monotonic() + SETUP_SECONDS
        return token

    def check(self, given: str) -> bool:
        with self._lock:
            wanted, expires = self._hash, self._expires
        right = secrets.compare_digest(digest(given).encode(), wanted.encode())
        return bool(wanted) and right and time.monotonic() < expires

    def used(self) -> None:
        with self._lock:
            self._hash, self._expires = "", 0.0


def _has_bearer(request: Request, token: str) -> bool:
    given = request.headers.get("authorization", "")
    return secrets.compare_digest(given.encode(), f"Bearer {token}".encode())


def _unauthorized() -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, headers={"WWW-Authenticate": "Bearer"})


def check_bearer(request: Request, token: str) -> None:
    if not _has_bearer(request, token):
        raise _unauthorized()


def check_header(request: Request) -> None:
    """Other websites can make a browser send requests, cookies included, but not with a header of
    their choice. This also holds for other programs on this computer, which count as the same
    site."""
    if not request.headers.get(HEADER):
        raise HTTPException(status.HTTP_403_FORBIDDEN, f"The header {HEADER} is missing.")


@dataclass(frozen=True)
class Principal:
    """Whoever sent a request."""

    actor: str
    """For the audit log."""
    role: Role
    user: User | None = None
    """Nobody in particular, with the administrator token."""
    login: LoginSession | None = None
    """For people in the console."""
    token: ApiToken | None = None
    """For scripts and the command line."""
    restricted: bool = False
    """A password without a second factor: may only add one."""


def _lower(one: Role, other: Role) -> Role:
    return one if _RANK[one] <= _RANK[other] else other


def identify(request: Request, *, touch: bool = True) -> Principal | None:
    store: Store = request.app.state.store
    if "authorization" in request.headers:
        if _has_bearer(request, request.app.state.admin_token):
            return Principal(ADMIN_TOKEN, Role.ADMIN)
        scheme, _, given = request.headers["authorization"].partition(" ")
        found = store.api_tokens.find(given.strip()) if scheme.lower() == "bearer" else None
        if found is None:
            return None
        token, user = found
        role = _lower(user.role, SCOPE_ROLE[TokenScope(token.scopes[0])])
        return Principal(f"{user.email} (token {token.name})", role, user, token=token)
    found_login = store.accounts.find_login(request.cookies.get(COOKIE, ""), touch=touch)
    if found_login is None:
        return None
    user, login = found_login
    restricted = user.password_hash is not None and not store.accounts.has_second_factor(user)
    return Principal(user.email, user.role, user, login, restricted=restricted)


def authenticate(request: Request) -> Principal:
    store: Store = request.app.state.store
    principal = identify(request)
    if not store.accounts.exist() and (principal is None or principal.actor != ADMIN_TOKEN):
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Gatehold is not set up yet. Open the setup link from the server's log.",
        )
    if principal is None:
        raise _unauthorized()
    if principal.login and request.method not in ("GET", "HEAD"):
        check_header(request)
    if principal.restricted and not request.url.path.startswith("/api/auth/"):
        raise problem(
            status.HTTP_403_FORBIDDEN,
            "Add a passkey or an authenticator app first.",
            "second_factor",
        )
    return principal


class _Require:
    def __init__(self, role: Role) -> None:
        self.role = role

    def __call__(self, principal: Annotated[Principal, Depends(authenticate)]) -> Principal:
        if _RANK[principal.role] < _RANK[self.role]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"This needs the role {self.role}.")
        return principal


Viewer = Annotated[Principal, Depends(_Require(Role.VIEWER))]
"""Sees everything but accounts and the audit log."""
Analyst = Annotated[Principal, Depends(_Require(Role.ANALYST))]
"""Also works on detections and cases, and tries out policies."""
Admin = Annotated[Principal, Depends(_Require(Role.ADMIN))]
"""Also decides what agents may do, and who has access."""


def _person(principal: Viewer) -> Principal:
    if principal.login is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only for people who are logged in.")
    return principal


Person = Annotated[Principal, Depends(_person)]


def is_stepped_up(request: Request, login: LoginSession) -> bool:
    settings: Settings = request.app.state.settings
    window = timedelta(minutes=settings.step_up_minutes)
    return login.stepped_up_at is not None and login.stepped_up_at > now() - window


def check_step_up(request: Request, principal: Principal) -> None:
    """For changes that matter most: whoever left a computer unlocked cannot make them."""
    if principal.token is not None:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "This is not possible with an API token. Use the console."
        )
    if principal.login is not None and not is_stepped_up(request, principal.login):
        raise problem(status.HTTP_403_FORBIDDEN, "Confirm that it is you first.", "step_up")


def _stepped_up(request: Request, principal: Annotated[Principal, Depends(authenticate)]) -> None:
    check_step_up(request, principal)


StepUp = Depends(_stepped_up)
"""Passkey or authenticator code in the last few minutes. The administrator token counts, because
whoever has it has the server."""


def set_cookie(request: Request, response: Response, token: str) -> None:
    settings: Settings = request.app.state.settings
    response.set_cookie(
        COOKIE,
        token,
        max_age=int(accounts(request).longest.total_seconds()),
        # Not for MCP servers, which are reached through the same address.
        path="/api",
        secure=settings.console_origin.startswith("https:"),
        httponly=True,
        samesite="strict",
    )


def delete_cookie(response: Response) -> None:
    response.delete_cookie(COOKIE, path="/api", httponly=True, samesite="strict")


def accounts(request: Request) -> Accounts:
    stored: Accounts = request.app.state.store.accounts
    return stored
