"""What is happening now, as server-sent events."""

import json
import time
from collections.abc import AsyncIterator

from anyio import to_thread
from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import StreamingResponse

from gatehold.api.auth import Viewer, identify
from gatehold.store.live import Live, Subscription, TooManyError

router = APIRouter()

CHECK_SECONDS = 15


async def _stream(request: Request, live: Live, subscription: Subscription) -> AsyncIterator[str]:
    try:
        yield "retry: 3000\n\n"
        checked = time.monotonic()
        while True:
            for kind, data in await subscription.next(CHECK_SECONDS):
                yield f"event: {kind}\ndata: {json.dumps(data)}\n\n"
            if time.monotonic() - checked >= CHECK_SECONDS:
                # Someone may have logged out or lost access. Watching does not count as use.
                if await to_thread.run_sync(lambda: identify(request, touch=False)) is None:
                    return
                checked = time.monotonic()
                yield ": still here\n\n"
    finally:
        live.unsubscribe(subscription)


@router.get("/live")
async def live(_: Viewer, request: Request) -> StreamingResponse:
    """Messages are ``event`` (an MCP message, without its content), ``detection`` and ``case``
    (something about it changed), ``storage`` (whether
    Gatehold can save changed), ``report`` (the daily report was filed), and ``missed`` if the
    reader was too slow. After reconnecting, get what happened in between from the other
    endpoints."""
    feed: Live = request.app.state.store.live
    try:
        subscription = feed.subscribe()
    except TooManyError:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Too many viewers.") from None
    return StreamingResponse(
        _stream(request, feed, subscription),
        media_type="text/event-stream",
        headers={"X-Accel-Buffering": "no"},
    )
