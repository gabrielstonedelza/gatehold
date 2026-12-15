"""Kill switches (addendum 01, A5). Analysts may engage one to stop an incident; only an
administrator, who confirms who they are, may release it."""

from datetime import datetime
from typing import Annotated

from anyio import to_thread
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field, model_validator

from gatehold.api.auth import Admin, Analyst, StepUp, Viewer
from gatehold.control import SwitchScope
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import KillSwitch
from gatehold.store.store import Store
from gatehold.store.switches import AlreadyReleasedError

router = APIRouter()


def _store(request: Request) -> Store:
    store: Store = request.app.state.store
    return store


Stored = Annotated[Store, Depends(_store)]


class SwitchView(BaseModel):
    id: str
    scope: SwitchScope
    target_id: str | None
    reason: str
    engaged_by: str
    engaged_at: datetime
    released_by: str | None
    released_at: datetime | None

    @classmethod
    def of(cls, switch: KillSwitch) -> "SwitchView":
        return cls.model_validate(switch, from_attributes=True)


class Engage(BaseModel):
    scope: SwitchScope
    target_id: str | None = Field(default=None, max_length=200)
    """The server, agent or session. Not for the global switch."""
    reason: str = Field(default="", max_length=500)

    @model_validator(mode="after")
    def _target(self) -> "Engage":
        if (self.scope is SwitchScope.GLOBAL) != (self.target_id is None):
            raise ValueError("target_id is for servers, agents and sessions, and only for them")
        return self


@router.get("/kill-switches")
def list_switches(
    _: Viewer, store: Stored, engaged: Annotated[bool, Query()] = True
) -> list[SwitchView]:
    found = store.switches.engaged() if engaged else store.switches.everyone()
    return [SwitchView.of(switch) for switch in found]


@router.post("/kill-switches", status_code=status.HTTP_201_CREATED)
async def engage(change: Engage, principal: Analyst, store: Stored) -> SwitchView:
    try:
        switch = await to_thread.run_sync(
            lambda: store.switches.engage(
                change.scope, change.target_id, change.reason, actor=principal.actor
            )
        )
    except NotFoundError as error:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"No such {error}.") from None
    return SwitchView.of(switch)


@router.post("/kill-switches/{switch_id}/release", dependencies=[StepUp])
async def release(switch_id: str, principal: Admin, store: Stored) -> SwitchView:
    try:
        switch = await to_thread.run_sync(
            lambda: store.switches.release(switch_id, actor=principal.actor)
        )
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such kill switch.") from None
    except AlreadyReleasedError:
        raise HTTPException(status.HTTP_409_CONFLICT, "It was released already.") from None
    return SwitchView.of(switch)
