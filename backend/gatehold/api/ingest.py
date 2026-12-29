"""Receives events from ``gatehold wrap`` processes."""

from anyio import to_thread
from fastapi import APIRouter, HTTPException, Request, status
from pydantic import ValidationError

from gatehold.api.auth import check_bearer
from gatehold.api.body import read_body
from gatehold.config import Settings
from gatehold.control import ENROLLMENT_HEADER
from gatehold.events import EventBatch
from gatehold.store.store import Store
from gatehold.store.tokens import Enrolled

router = APIRouter()

# Wrappers send about 4 MB of text at most, which JSON escaping can make several times larger.
MAX_BATCH_BYTES = 32_000_000


async def token_of(request: Request) -> Enrolled | None:
    """The enrollment that the sender's token belongs to, if it sent one."""
    store: Store = request.app.state.store
    if (given := request.headers.get(ENROLLMENT_HEADER)) is None:
        return None
    enrolled = store.enrollment.find(given.strip())
    if enrolled is None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, "Gatehold did not accept this enrollment token."
        )
    return enrolled


def refuse_enrolled(store: Store, agent_ids: set[str]) -> None:
    """For a sender without a token, who must not pass for an agent that has one."""
    if any(store.enrollment.is_enrolled(agent_id) for agent_id in agent_ids):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "This agent is enrolled: send its enrollment token."
        )


def _as_enrolled(batch: EventBatch, enrolled: Enrolled) -> EventBatch:
    """Each wrapper speaks for one agent, whose identity comes from its token."""
    agent = {"agent_id": enrolled.agent_id}
    return batch.model_copy(
        update={
            "events": [event.model_copy(update=agent) for event in batch.events],
            "sessions": [
                info.model_copy(
                    update={**agent, "agent_name": enrolled.agent_name, "enrolled": True}
                )
                for info in batch.sessions
            ],
        }
    )


def _check_unenrolled(batch: EventBatch, store: Store, tag: bool) -> EventBatch:
    claimed = {event.agent_id for event in batch.events} | {s.agent_id for s in batch.sessions}
    refuse_enrolled(store, claimed)
    if not tag:
        return batch
    sessions = [info.model_copy(update={"enrolled": False}) for info in batch.sessions]
    return batch.model_copy(update={"sessions": sessions})


@router.post("/ingest", status_code=status.HTTP_204_NO_CONTENT)
async def ingest(request: Request) -> None:
    check_bearer(request, request.app.state.ingest_token)
    store: Store = request.app.state.store
    settings: Settings = request.app.state.settings
    enrolled = await token_of(request)
    try:
        batch = EventBatch.model_validate_json(await read_body(request, MAX_BATCH_BYTES))
    except ValidationError:
        # Without the details, which quote the content.
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT) from None
    if enrolled is not None:
        batch = _as_enrolled(batch, enrolled)
        if not store.enrollment.was_used(enrolled):
            await to_thread.run_sync(store.enrollment.used, enrolled)
    else:
        # Refused or tagged alike: the HTTP proxy refuses, but these calls already happened.
        batch = _check_unenrolled(batch, store, settings.unenrolled_clients != "allow")
    # Answer only once the events are on disk: the sender then deletes its copy.
    await to_thread.run_sync(store.add, batch)
