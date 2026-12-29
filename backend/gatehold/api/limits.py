"""Applies to every API request, before anything else looks at it."""

from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

MAX_BODY_BYTES = 1_000_000
LARGER = {
    "/api/ingest": 32_000_000,
    "/api/code/changes": 32_000_000,
    "/api/code/commands": 32_000_000,
    "/api/code/commands/done": 32_000_000,
    "/api/code/readings": 32_000_000,
}


class ApiLimits:
    """Bodies are read before it is known who sent them, so they must not be large. Answers must
    not stay in a cache after logging out."""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not scope["path"].startswith("/api/"):
            await self._app(scope, receive, send)
            return
        limit = LARGER.get(scope["path"], MAX_BODY_BYTES)
        announced = Headers(scope=scope).get("content-length", "0")
        if not announced.isdecimal() or int(announced) > limit:
            await JSONResponse({"detail": "Content Too Large"}, 413)(scope, receive, send)
            return
        received = 0

        async def limited() -> Message:
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > limit:
                raise HTTPException(413)
            return message

        async def marked(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                # Compressing a stream on the way would hold it back.
                headers["Cache-Control"] = "no-store, no-transform"
                headers["X-Content-Type-Options"] = "nosniff"
            await send(message)

        await self._app(scope, limited, marked)
