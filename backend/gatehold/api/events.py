"""Recorded MCP messages."""

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request

from gatehold.api.auth import require_admin
from gatehold.events import Decision, Event
from gatehold.store.store import Store

router = APIRouter(prefix="/events", dependencies=[Depends(require_admin)])


@router.get("")
def list_events(
    request: Request,
    decision: Decision | None = None,
    agent_id: str | None = None,
    session_id: str | None = None,
    since: datetime | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[Event]:
    """Newest first."""
    store: Store = request.app.state.store
    found = store.events.search(
        limit=limit, decision=decision, agent_id=agent_id, session_id=session_id, since=since
    )
    return store.events.load(found)
