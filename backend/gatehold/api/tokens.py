"""API tokens for scripts and the command line, and enrollment tokens for agents."""

from datetime import datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field

from gatehold.api.auth import SCOPE_ROLE, Admin, Person, StepUp
from gatehold.config import Settings
from gatehold.control import ENROLLMENT_HEADER, TokenScope
from gatehold.store.accounts import ConflictError
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import Role, now
from gatehold.store.store import Store
from gatehold.store.tokens import ApiTokens, EnrollmentTokens

api_tokens = APIRouter(prefix="/tokens")
enrollment = APIRouter(prefix="/enrollment")

_RANK = {Role.VIEWER: 0, Role.ANALYST: 1, Role.ADMIN: 2}
Name = Annotated[str, Field(min_length=1, max_length=100, pattern=r"^[^\x00-\x1f]+$")]
Days = Annotated[int | None, Field(ge=1, le=366)]


def _store(request: Request) -> Store:
    store: Store = request.app.state.store
    return store


Stored = Annotated[Store, Depends(_store)]


def _expires(days: int | None) -> datetime | None:
    return now() + timedelta(days=days) if days else None


class ApiTokenView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    scopes: list[TokenScope]
    created_at: datetime
    expires_at: datetime | None
    last_used_at: datetime | None


class NewApiToken(BaseModel):
    name: Name
    scope: TokenScope
    """``read`` acts as a viewer, ``write`` as an analyst, ``admin`` as an administrator. Never more
    than one's own role."""
    expires_in_days: Days = 90
    """Empty for a token that does not expire."""


class CreatedApiToken(BaseModel):
    token: ApiTokenView
    secret: str
    """Shown only here."""


class EnrollmentView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    agent_name: str
    agent_id: str | None
    """Once the agent has been seen."""
    created_by: str
    created_at: datetime
    expires_at: datetime | None
    used_at: datetime | None
    revoked_at: datetime | None


class NewEnrollment(BaseModel):
    agent_name: Name
    expires_in_days: Days = None


class CreatedEnrollment(BaseModel):
    enrollment: EnrollmentView
    secret: str
    """Shown only here."""
    header: str = ENROLLMENT_HEADER
    """Where agents that use the HTTP proxy send it. ``gatehold wrap`` reads it from
    GATEHOLD_ENROLLMENT_TOKEN."""


class EnrollmentList(BaseModel):
    unenrolled_clients: str
    """What happens to agents without a token: allow, tag or block."""
    tokens: list[EnrollmentView]


@api_tokens.get("")
def list_api_tokens(principal: Person, store: Stored) -> list[ApiTokenView]:
    assert principal.user  # noqa: S101
    tokens: ApiTokens = store.api_tokens
    return [ApiTokenView.model_validate(token) for token in tokens.mine(principal.user)]


@api_tokens.post("", status_code=status.HTTP_201_CREATED, dependencies=[StepUp])
def create_api_token(new: NewApiToken, principal: Person, store: Stored) -> CreatedApiToken:
    assert principal.user  # noqa: S101
    if _RANK[SCOPE_ROLE[new.scope]] > _RANK[principal.user.role]:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "A token cannot do more than your role allows."
        )
    try:
        token, secret = store.api_tokens.create(
            principal.user, new.name, new.scope, _expires(new.expires_in_days)
        )
    except ConflictError as error:
        raise HTTPException(status.HTTP_409_CONFLICT, str(error)) from None
    return CreatedApiToken(token=ApiTokenView.model_validate(token), secret=secret)


@api_tokens.delete("/{token_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_api_token(token_id: str, principal: Person, store: Stored) -> None:
    assert principal.user  # noqa: S101
    try:
        store.api_tokens.revoke(principal.user, token_id, actor=principal.actor)
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None


@enrollment.get("")
def list_enrollment(_: Admin, store: Stored, request: Request) -> EnrollmentList:
    settings: Settings = request.app.state.settings
    tokens: EnrollmentTokens = store.enrollment
    return EnrollmentList(
        unenrolled_clients=settings.unenrolled_clients,
        tokens=[EnrollmentView.model_validate(row) for row in tokens.everything()],
    )


@enrollment.post("", status_code=status.HTTP_201_CREATED)
def create_enrollment(new: NewEnrollment, principal: Admin, store: Stored) -> CreatedEnrollment:
    try:
        row, secret = store.enrollment.create(
            new.agent_name, _expires(new.expires_in_days), actor=principal.actor
        )
    except ConflictError as error:
        raise HTTPException(status.HTTP_409_CONFLICT, str(error)) from None
    return CreatedEnrollment(enrollment=EnrollmentView.model_validate(row), secret=secret)


@enrollment.delete("/{token_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_enrollment(token_id: str, principal: Admin, store: Stored) -> None:
    try:
        store.enrollment.revoke(token_id, actor=principal.actor)
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
