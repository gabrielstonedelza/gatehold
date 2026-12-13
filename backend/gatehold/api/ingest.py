"""Receives events from ``gatehold wrap`` processes."""

import secrets

from anyio import to_thread
from fastapi import APIRouter, HTTPException, Request, status
from pydantic import ValidationError

from gatehold.api.body import read_body
from gatehold.events import EventBatch
from gatehold.store.store import Store

router = APIRouter()

# Wrappers send about 4 MB of text at most, which JSON escaping can make several times larger.
MAX_BATCH_BYTES = 32_000_000


@router.post("/ingest", status_code=status.HTTP_204_NO_CONTENT)
async def ingest(request: Request) -> None:
    expected = f"Bearer {request.app.state.ingest_token}"
    given = request.headers.get("authorization", "")
    if not secrets.compare_digest(given.encode(), expected.encode()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED)
    try:
        batch = EventBatch.model_validate_json(await read_body(request, MAX_BATCH_BYTES))
    except ValidationError:
        # Without the details, which quote the content.
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT) from None
    store: Store = request.app.state.store
    # Answer only once the events are on disk: the sender then deletes its copy.
    await to_thread.run_sync(store.events.write, batch.events, batch.batch_id)
