"""Usage caps (addendum 01, A5). Administrators set them; everyone can see them and whether they
are exceeded."""

from datetime import datetime
from typing import Annotated

from anyio import to_thread
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, model_validator

from gatehold.api.auth import Admin, Viewer
from gatehold.control import CapAction, CapMetric, CapScope
from gatehold.store.caps import LONGEST_WINDOW_S, describe
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import UsageCap
from gatehold.store.store import Store

router = APIRouter()


def _store(request: Request) -> Store:
    store: Store = request.app.state.store
    return store


Stored = Annotated[Store, Depends(_store)]


class CapBody(BaseModel):
    scope: CapScope
    agent_id: str | None = None
    """For one agent only. Required for caps per agent; not allowed for global caps."""
    metric: CapMetric
    window_s: int = Field(ge=10, le=LONGEST_WINDOW_S)
    limit: int = Field(ge=1)
    action: CapAction = CapAction.ALERT
    enabled: bool = True

    @model_validator(mode="after")
    def _target(self) -> "CapBody":
        if self.scope is CapScope.AGENT and not self.agent_id:
            raise ValueError("A cap per agent needs agent_id.")
        if self.scope is CapScope.GLOBAL and self.agent_id:
            raise ValueError("A global cap is for all agents, without agent_id.")
        return self


class CapView(CapBody):
    id: str
    description: str
    exceeded_until: datetime | None = None
    """For caps that span proxies: when the latest excess ends. Not known for sessions."""


def _views(store: Store, caps: list[UsageCap]) -> list[CapView]:
    exceeded: dict[str, datetime] = {}
    for found in store.caps.exceeded():
        exceeded[found.cap_id] = max(found.until, exceeded.get(found.cap_id, found.until))
    return [
        CapView(
            **cap.model_dump(),
            description=describe(cap),
            exceeded_until=exceeded.get(cap.id),
        )
        for cap in caps
    ]


@router.get("/caps")
def list_caps(_: Viewer, store: Stored) -> list[CapView]:
    return _views(store, store.caps.everyone())


async def _put(store: Store, cap: UsageCap, actor: str) -> CapView:
    try:
        stored = await to_thread.run_sync(lambda: store.caps.put(cap, actor=actor))
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such agent.") from None
    (view,) = _views(store, [stored])
    return view


@router.post("/caps", status_code=status.HTTP_201_CREATED)
async def add_cap(body: CapBody, principal: Admin, store: Stored) -> CapView:
    return await _put(store, UsageCap(**body.model_dump()), principal.actor)


@router.put("/caps/{cap_id}")
async def change_cap(cap_id: str, body: CapBody, principal: Admin, store: Stored) -> CapView:
    if not any(cap.id == cap_id for cap in store.caps.everyone()):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such cap.")
    return await _put(store, UsageCap(id=cap_id, **body.model_dump()), principal.actor)


@router.delete("/caps/{cap_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_cap(cap_id: str, principal: Admin, store: Stored) -> None:
    try:
        await to_thread.run_sync(lambda: store.caps.remove(cap_id, actor=principal.actor))
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such cap.") from None
