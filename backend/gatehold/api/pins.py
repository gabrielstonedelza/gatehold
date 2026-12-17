"""Server pins (addendum 01, A6). ``gatehold wrap`` checks a server before starting it; people
confirm the pins that it created, and administrators enforce them."""

from datetime import datetime
from typing import Annotated, Any

from anyio import to_thread
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from gatehold.api.auth import Admin, Viewer, check_bearer
from gatehold.control import PinType
from gatehold.events import SessionInfo
from gatehold.policy.pins import Observed
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import McpServer, ServerPin
from gatehold.store.store import Store

router = APIRouter()


def _store(request: Request) -> Store:
    store: Store = request.app.state.store
    return store


Stored = Annotated[Store, Depends(_store)]


class CheckBody(BaseModel):
    session: SessionInfo
    observed: list[Observed] = Field(max_length=10)


class CheckAnswer(BaseModel):
    problems: list[str]
    refused: bool
    """If set, the server must not be started."""


@router.post("/pins/check", include_in_schema=False)
async def check(body: CheckBody, request: Request, store: Stored) -> CheckAnswer:
    check_bearer(request, request.app.state.ingest_token)
    found = await to_thread.run_sync(store.pins.check, body.session, body.observed)
    return CheckAnswer(problems=found.found, refused=found.refused)


class PinView(BaseModel):
    id: str
    server_id: str
    server: str
    target: str
    pin_type: PinType
    pin_value: str
    allowed_source: dict[str, Any]
    enforced: bool
    created_at: datetime
    confirmed_by: str | None
    confirmed_at: datetime | None

    @classmethod
    def of(cls, pin: ServerPin, server: McpServer | None) -> "PinView":
        return cls(
            **pin.model_dump(exclude={"server_id"}),
            server_id=pin.server_id,
            server=server.name if server else pin.server_id,
            target=server.command_or_url if server else "",
        )


class PinChange(BaseModel):
    pin_value: str | None = Field(default=None, min_length=1, max_length=500)
    enforced: bool | None = None
    allowed_source: dict[str, list[str]] | None = None
    """``packages`` (such as ``@scope/*``) and ``hosts`` that the server may come from."""
    confirm: bool = False


@router.get("/pins")
def list_pins(_: Viewer, store: Stored) -> list[PinView]:
    return [PinView.of(pin, server) for pin, server in store.pins.everyone()]


@router.put("/pins/{pin_id}")
async def change_pin(pin_id: str, change: PinChange, principal: Admin, store: Stored) -> PinView:
    try:
        pin = await to_thread.run_sync(
            lambda: store.pins.change(
                pin_id,
                actor=principal.actor,
                pin_value=change.pin_value,
                enforced=change.enforced,
                allowed_source=change.allowed_source,
                confirm=change.confirm,
            )
        )
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such pin.") from None
    server = next((s for p, s in store.pins.everyone() if p.id == pin.id), None)
    return PinView.of(pin, server)


@router.delete("/pins/{pin_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_pin(pin_id: str, principal: Admin, store: Stored) -> None:
    try:
        await to_thread.run_sync(lambda: store.pins.remove(pin_id, actor=principal.actor))
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such pin.") from None
