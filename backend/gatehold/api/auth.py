"""Access control for the API.

For now one administrator token, kept in the data directory. Accounts, roles and passkeys replace
it in Phase 6.
"""

import secrets

from fastapi import HTTPException, Request, status


def check_bearer(request: Request, token: str) -> None:
    given = request.headers.get("authorization", "")
    if not secrets.compare_digest(given.encode(), f"Bearer {token}".encode()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, headers={"WWW-Authenticate": "Bearer"})


def require_admin(request: Request) -> None:
    check_bearer(request, request.app.state.admin_token)
