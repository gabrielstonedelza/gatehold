"""Temporary access (addendum 01, A8): analysts give an agent an extra rule for a while."""

from datetime import datetime, timedelta
from typing import Annotated, Any

from anyio import to_thread
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from gatehold.api.auth import Analyst, Viewer
from gatehold.policy.profile import Rule
from gatehold.store.grants import GrantError, RevokedError
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import Grant, now
from gatehold.store.store import Store

router = APIRouter()


def _store(request: Request) -> Store:
    store: Store = request.app.state.store
    return store


Stored = Annotated[Store, Depends(_store)]


class GrantView(BaseModel):
    id: str
    agent_id: str
    rule: dict[str, Any]
    starts_at: datetime
    expires_at: datetime
    reason: str
    approved_by: str
    approval_request_id: str | None
    revoked_at: datetime | None
    revoked_by: str | None
    active: bool

    @classmethod
    def of(cls, grant: Grant) -> "GrantView":
        moment = now()
        return cls(
            **grant.model_dump(),
            active=grant.revoked_at is None and grant.starts_at <= moment < grant.expires_at,
        )


class GrantIn(BaseModel):
    rule: Rule
    """Its effect is always allow."""
    minutes: int = Field(ge=15, le=7 * 24 * 60)
    reason: str = Field(min_length=1, max_length=500)


@router.get("/agents/{agent_id}/grants")
def list_grants(
    agent_id: str, _: Viewer, store: Stored, past: Annotated[bool, Query()] = False
) -> list[GrantView]:
    return [GrantView.of(grant) for grant in store.grants.of(agent_id, past=past)]


@router.post("/agents/{agent_id}/grants", status_code=status.HTTP_201_CREATED)
async def create_grant(
    agent_id: str, given: GrantIn, principal: Analyst, store: Stored
) -> GrantView:
    try:
        grant = await to_thread.run_sync(
            lambda: store.grants.create(
                agent_id,
                given.rule,
                timedelta(minutes=given.minutes),
                given.reason,
                actor=principal.actor,
            )
        )
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such agent.") from None
    except GrantError as error:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"{error}.") from None
    return GrantView.of(grant)


@router.post("/grants/{grant_id}/revoke")
async def revoke_grant(grant_id: str, principal: Analyst, store: Stored) -> GrantView:
    try:
        grant = await to_thread.run_sync(
            lambda: store.grants.revoke(grant_id, actor=principal.actor)
        )
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such grant.") from None
    except RevokedError:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "It was revoked already, or has expired."
        ) from None
    return GrantView.of(grant)
