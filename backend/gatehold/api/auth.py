"""Access control for the API.

People log in and are then known by a cookie. The administrator token, kept in the data directory,
is for the command line, for scripts, and for getting back in. ``gatehold wrap`` has a token of its
own, which only lets it submit events and read policies.
"""

import secrets
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, Response, status

from gatehold.config import Settings
from gatehold.store.accounts import LONGEST
from gatehold.store.models import LoginSession, Role, User
from gatehold.store.store import Store

COOKIE = "gatehold_session"
HEADER = "x-gatehold"

_RANK = {Role.VIEWER: 0, Role.ANALYST: 1, Role.ADMIN: 2}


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


def identify(request: Request, *, touch: bool = True) -> Principal | None:
    store: Store = request.app.state.store
    if "authorization" in request.headers:
        if _has_bearer(request, request.app.state.admin_token):
            return Principal("admin-token", Role.ADMIN)
        return None
    found = store.accounts.find_login(request.cookies.get(COOKIE, ""), touch=touch)
    if found is None:
        return None
    user, login = found
    return Principal(user.email, user.role, user, login)


def authenticate(request: Request) -> Principal:
    principal = identify(request)
    if principal is None:
        raise _unauthorized()
    if principal.login and request.method not in ("GET", "HEAD"):
        check_header(request)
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
    if principal.user is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only for people who are logged in.")
    return principal


Person = Annotated[Principal, Depends(_person)]


def set_cookie(request: Request, response: Response, token: str) -> None:
    settings: Settings = request.app.state.settings
    response.set_cookie(
        COOKIE,
        token,
        max_age=int(LONGEST.total_seconds()),
        # Not for MCP servers, which are reached through the same address.
        path="/api",
        secure=settings.console_origin.startswith("https:"),
        httponly=True,
        samesite="strict",
    )


def delete_cookie(response: Response) -> None:
    response.delete_cookie(COOKIE, path="/api", httponly=True, samesite="strict")
