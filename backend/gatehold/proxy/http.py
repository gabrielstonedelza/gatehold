"""Streamable HTTP proxy: offers each configured server to agents at ``/mcp/<name>``.

Headers, including the agent's own credentials, go through unchanged, and response bodies are
streamed on as they arrive.
"""

import hashlib
import json
import socket
import time
from collections import OrderedDict
from collections.abc import AsyncIterator
from dataclasses import dataclass, replace
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx2
import structlog
from anyio import to_thread
from fastapi import APIRouter, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse, StreamingResponse

from gatehold.api.body import read_body
from gatehold.config import Settings, is_loopback
from gatehold.control import ENROLLMENT_HEADER, PinType, RequestState
from gatehold.engine.analyze import Analyzer
from gatehold.events import Ruling, Transport, new_id
from gatehold.policy.guard import PASS, Check, Guard, refuse, subject
from gatehold.policy.pins import Observed, certificate_fingerprint
from gatehold.policy.window import Window
from gatehold.proxy.approval import Local, asked_for, hold_here, settle
from gatehold.proxy.conversation import Conversation, make_id
from gatehold.proxy.recorder import Recorder
from gatehold.proxy.redact import Redactor

if TYPE_CHECKING:
    from gatehold.store.tokens import Enrolled

router = APIRouter()
log = structlog.get_logger(__name__)

MAX_REQUEST_BYTES = 32_000_000
LARGE_BODY_BYTES = 100_000
"""Above this, checking policies could hold up other agents, and moves to another thread."""
MAX_RECORDED_BYTES = 16_000_000
MAX_CONVERSATIONS = 10_000
IDLE_SECONDS = 1800

_HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


def create_client() -> httpx2.AsyncClient:
    client = httpx2.AsyncClient(
        # The client is shared by all agents, so it must not keep cookies from one for another.
        cookies=CookieJar(policy=DefaultCookiePolicy(allowed_domains=[])),
        follow_redirects=False,
        # Tool calls can take any amount of time.
        timeout=httpx2.Timeout(None, connect=10),
        limits=httpx2.Limits(max_connections=None, max_keepalive_connections=50),
    )
    client.headers.clear()
    return client


@dataclass
class _Entry:
    conversation: Conversation
    last_used: float


class Conversations:
    """Finds the conversation that a request belongs to.

    Up to protocol 2025-11-25 a server may hand out a session id. Where there is none, requests
    from one client to one server count as a session until a pause of ``IDLE_SECONDS``.
    """

    def __init__(self, analyzer: Analyzer) -> None:
        self._analyzer = analyzer
        self._entries: OrderedDict[tuple[str, ...], _Entry] = OrderedDict()

    def find(
        self,
        name: str,
        url: str,
        client: str,
        user_agent: str,
        session: str | None,
        enrolled: "Enrolled | None" = None,
        tag: bool = False,
    ) -> Conversation:
        server_id = make_id(name, url)
        who = enrolled.agent_id if enrolled else ""
        key = (
            (server_id, "session", session, who)
            if session
            else (server_id, client, user_agent, who)
        )
        now = time.monotonic()
        entry = self._entries.pop(key, None)
        if entry is None or (not session and now - entry.last_used > IDLE_SECONDS):
            # A session id works like a password, so only its hash is kept.
            hashed = hashlib.sha256(f"{server_id}\0{session}".encode()).hexdigest()[:32]
            conversation = Conversation(
                server_id=server_id,
                server_name=name,
                transport=Transport.HTTP,
                target=url,
                host=socket.gethostname() if is_loopback(client) else client,
                analyzer=self._analyzer,
                fallback_name=user_agent.split("/")[0].split(" ")[0] or "unknown",
                session_id=hashed if session else new_id(),
                enrolled_as=(enrolled.agent_id, enrolled.agent_name) if enrolled else None,
                enrolled=True if enrolled else (False if tag else None),
            )
            entry = _Entry(conversation, now)
        entry.last_used = now
        self._entries[key] = entry
        if len(self._entries) > MAX_CONVERSATIONS:
            self._entries.popitem(last=False)
        return entry.conversation if session else entry.conversation.exchange()


class _EventStream:
    """Extracts the messages from a server-sent event stream."""

    def __init__(self) -> None:
        self._buffer = bytearray()
        self._data: list[bytes] = []
        self._oversized = False
        self._begun = 0

    @property
    def unread(self) -> int:
        """How many of the last bytes belong to an event that is not complete."""
        return self._begun + len(self._buffer)

    def feed(self, chunk: bytes) -> list[bytes]:
        messages: list[bytes] = []
        self._buffer += chunk
        if b"\n" not in chunk:
            if len(self._buffer) > MAX_RECORDED_BYTES:
                self._buffer.clear()
                self._oversized = True
            return messages
        *lines, self._buffer = self._buffer.split(b"\n")
        for line in lines:
            self._begun += len(line) + 1
            line = line.removesuffix(b"\r")
            if not line:
                self._begun = 0
            if self._oversized and not line:
                # Recorded as unreadable, so that its passing is at least visible.
                self._data = [b"(too large)"]
                self._oversized = False
            if line.startswith(b"data:"):
                self._data.append(bytes(line[5:].removeprefix(b" ")))
            elif not line and self._data:
                message = b"\n".join(self._data)
                self._data.clear()
                if message:  # an empty one only primes the client for reconnecting
                    messages.append(message)
        return messages


async def _answer_whole(
    upstream: httpx2.Response,
    conversation: Conversation,
    guard: Guard,
    recorder: Recorder,
    streaming: bool,
) -> Response:
    """An answer that may have to be changed before the agent sees it: a list of tools, from
    which tools that the agent may not use are removed, or a tool's result to quarantine. It is
    read whole."""
    try:
        body = bytearray()
        async for chunk in upstream.aiter_raw():
            body += chunk
            if len(body) > MAX_RECORDED_BYTES:
                refusal = "Gatehold blocked an answer too long to check."
                return JSONResponse(
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": refusal}},
                    status_code=status.HTTP_502_BAD_GATEWAY,
                )
    finally:
        await upstream.aclose()
    if streaming:
        reader = _EventStream()
        messages = reader.feed(bytes(body)) + reader.feed(b"\n\n")
        content = b"".join(
            b"data: " + guard.answer(message, conversation) + b"\n\n" for message in messages
        )
    else:
        messages = [bytes(body)] if body.strip() else []
        content = guard.answer(bytes(body), conversation)
    for message in messages:
        recorder.record(conversation, message, from_agent=False)
    response = Response(content, status_code=upstream.status_code)
    response.raw_headers = [
        *_forwardable(upstream.headers, "date", "server", "content-length"),
        (b"content-length", str(len(content)).encode()),
    ]
    return response


TLS_CHECK_SECONDS = 300
"""How long the certificate a server was found to present is trusted to stay the same."""
_tls_checked: dict[str, tuple[float, str | None]] = {}


async def _tls_refusal(state: Any, conversation: Conversation, url: str) -> str | None:
    """Why a remote server must not be connected, if it presents another certificate than an
    enforced pin says. A server without pins gets an unenforced one."""
    known = _tls_checked.get(conversation.server_id)
    if known and time.monotonic() - known[0] < TLS_CHECK_SECONDS:
        return known[1]
    refusal: str | None = None
    try:
        fingerprint = await to_thread.run_sync(certificate_fingerprint, url, None)
        observed = [Observed(pin_type=PinType.TLS_FINGERPRINT, value=fingerprint)]
        found = await to_thread.run_sync(state.store.pins.check, conversation.info, observed)
        if found.refused:
            refusal = (
                f"Gatehold did not connect the MCP server '{conversation.server_name}': "
                f"{' '.join(found.found)}"
            )
    except Exception as error:
        # Unreachable, most likely; forwarding the request will say so.
        log.warning("certificate_not_checked", problem=type(error).__name__)
        return None
    _tls_checked[conversation.server_id] = (time.monotonic(), refusal)
    return refusal


async def _noted(
    chunks: AsyncIterator[bytes],
    conversation: Conversation,
    guard: Guard,
    recorder: Recorder,
    streaming: bool,
) -> AsyncIterator[bytes]:
    """What the agent gets, each message only once it is noted what it says. Nothing waits for more
    than the message that it belongs to."""
    reader = _EventStream()
    held = bytearray()
    unread = False

    async def learn(message: bytes) -> bytes | None:
        if len(message) > LARGE_BODY_BYTES:
            refused = await to_thread.run_sync(guard.learn, message, conversation)
        else:
            refused = guard.learn(message, conversation)
        recorder.record(conversation, message, from_agent=False)
        return refused

    async for chunk in chunks:
        if streaming and guard.blocks_server(conversation.server_id):
            return
        held += chunk
        messages = reader.feed(chunk) if streaming else []
        if len(held) > MAX_RECORDED_BYTES:
            # Too large to be looked at. It goes on, and counts as if it could hold anything.
            if not unread:
                await to_thread.run_sync(guard.learn_unread, conversation)
                if not streaming:
                    recorder.record(conversation, b"(too large)", from_agent=False)
                unread = True
            yield bytes(held)
            held.clear()
            continue
        if not streaming:
            if unread:
                yield bytes(held)
                held.clear()
            continue
        refused = [await learn(message) for message in messages]
        ready = len(held) - min(reader.unread, len(held))
        if any(one is not None for one in refused):
            for message, instead in zip(messages, refused, strict=True):
                yield b"data: " + (message if instead is None else instead) + b"\n\n"
        elif ready:
            yield bytes(held[:ready])
        del held[:ready]
    if not held:
        return
    if streaming or unread:
        # An event that never ended. A client may read it all the same.
        messages = reader.feed(b"\n\n") if streaming else []
    else:
        messages = [bytes(held)] if held.strip() else []
    for message in messages:
        if (instead := await learn(message)) is not None:
            yield (b"data: " + instead + b"\n\n") if streaming else instead
            return
    yield bytes(held)


async def _hold(
    body: bytes, check: Check, held: Ruling, conversation: Conversation, request: Request
) -> Check:
    """Until a person decides, or the agent stops waiting. Takes no thread meanwhile."""
    state = request.app.state
    guard: Guard = state.guard
    try:
        tool, arguments = subject(json.loads(body), conversation) or ("", None)
        asked = asked_for(conversation, held, tool, arguments, state.ingest_token.encode())
        outcome = await hold_here(
            Local(state.store.approvals),
            asked,
            longest=state.settings.approval_hold_seconds,
            gone=request.is_disconnected,
        )
    except Exception as error:
        log.error("approval_not_asked", problem=type(error).__name__)
        unasked = (
            "Gatehold blocked this call: it needs a person's approval, "
            "which cannot be asked for now."
        )
        return refuse(body, replace(held, approval=None, message=unasked))
    stopped = guard.stopped(conversation) if outcome.state is RequestState.APPROVED else None
    final = settle(body, check, outcome, stopped)
    if not final.blocked:
        guard.passed(body, conversation, final)
    return final


def _forwardable(headers: httpx2.Headers, *also_drop: str) -> list[tuple[bytes, bytes]]:
    named = {name.strip().lower() for name in headers.get("connection", "").split(",")}
    drop = _HOP_BY_HOP | named | set(also_drop)
    return [(k.lower(), v) for k, v in headers.raw if k.decode("latin-1").lower() not in drop]


def _refuse(message: str) -> JSONResponse:
    return JSONResponse(
        {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": message}},
        status_code=status.HTTP_401_UNAUTHORIZED,
    )


def _check_origin(request: Request, settings: Settings) -> None:
    """Only browsers send ``Origin``. Keeps websites from reaching servers through Gatehold."""
    origin = request.headers.get("origin")
    if origin is not None and urlsplit(origin).hostname not in settings.allowed_hosts:
        raise HTTPException(status.HTTP_403_FORBIDDEN)


@router.api_route("/mcp/{name}", methods=["GET", "POST", "DELETE"], include_in_schema=False)
async def proxy(name: str, request: Request) -> Response:
    state = request.app.state
    settings: Settings = state.settings
    recorder: Recorder = state.recorder
    client: httpx2.AsyncClient = state.http_client
    conversations: Conversations = state.conversations
    guard: Guard = state.guard

    _check_origin(request, settings)
    if name not in settings.servers:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown MCP server")
    url = httpx2.URL(str(settings.servers[name]))
    if request.query_params:
        url = url.copy_merge_params(str(request.query_params))
    # Without user information and query, which may hold credentials.
    public_url = Redactor().text(f"{url.scheme}://{url.netloc.decode()}{url.path}")
    enrolled = None
    if (given := request.headers.get(ENROLLMENT_HEADER)) is not None:
        enrolled = state.store.enrollment.find(given.strip())
        if enrolled is None:
            return _refuse("Gatehold did not accept this enrollment token.")
        if not state.store.enrollment.was_used(enrolled):
            await to_thread.run_sync(state.store.enrollment.used, enrolled)
    elif settings.unenrolled_clients == "block":
        return _refuse(
            "Gatehold lets only enrolled agents through. Ask an administrator for an enrollment "
            f"token, and send it in the header {ENROLLMENT_HEADER}."
        )
    body = await read_body(request, MAX_REQUEST_BYTES)

    def find(session: str | None) -> Conversation:
        return conversations.find(
            name,
            public_url,
            request.client.host if request.client else "unknown",
            request.headers.get("user-agent", ""),
            session,
            enrolled,
            tag=settings.unenrolled_clients == "tag",
        )

    session = request.headers.get("mcp-session-id")
    headers = _forwardable(
        httpx2.Headers(request.headers.raw),
        "host",
        "content-length",
        "accept-encoding",
        ENROLLMENT_HEADER,
    )
    # A compressed response could not be read on its way through.
    headers.append((b"accept-encoding", b"identity"))
    outgoing = client.build_request(
        request.method, url, headers=headers, content=body if request.method == "POST" else None
    )
    conversation = find(session)
    who = request.client
    window = state.windows.behind(
        who.host if who else "",
        who.port if who else 0,
        (request.scope.get("server") or ("", 0))[1] or 0,
        request.headers.get("user-agent", ""),
        enrolled.agent_id if enrolled else "",
    )

    def place(conversation: Conversation) -> None:
        """A session stays in its window, whichever connection it comes through."""
        known = conversation.window
        if not session or (isinstance(known, Window) and not known.placed):
            conversation.window = window

    place(conversation)
    if body and not window.ready and guard.remembers(conversation):
        await to_thread.run_sync(lambda: conversation.notes)
    if url.scheme == "https" and (refusal := await _tls_refusal(state, conversation, str(url))):
        return JSONResponse(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32002, "message": refusal}},
            status_code=status.HTTP_502_BAD_GATEWAY,
        )
    check = PASS
    if body and len(body) > LARGE_BODY_BYTES:
        check = await to_thread.run_sync(guard.check, body, conversation)
    elif body:
        check = guard.check(body, conversation)
    elif guard.blocks_server(conversation.server_id) and request.method == "GET":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Gatehold blocked this MCP server.")
    if (held := check.held) is not None:
        check = await _hold(body, check, held, conversation, request)
    if check.blocked:
        recorder.record(conversation, body, from_agent=True, rulings=check.rulings)
        if check.instead is not None:
            # The server asked something and waits. It learns that there is no answer.
            outgoing = client.build_request(
                request.method, url, headers=headers, content=check.instead
            )
            try:
                await client.send(outgoing)
            except httpx2.HTTPError as error:
                log.warning("mcp_server_unreachable", server=name, problem=type(error).__name__)
        if check.reply is None:
            return Response(status_code=status.HTTP_202_ACCEPTED)
        return Response(check.reply, media_type="application/json")
    if body and session:
        recorder.record(conversation, body, from_agent=True, rulings=check.rulings)
    try:
        upstream = await client.send(outgoing, stream=True)
    except httpx2.HTTPError as error:
        if body and not session:
            recorder.record(conversation, body, from_agent=True, rulings=check.rulings)
        log.warning("mcp_server_unreachable", server=name, problem=type(error).__name__)
        message = f"Gatehold could not reach the MCP server '{name}'."
        return JSONResponse(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": message}},
            status_code=status.HTTP_502_BAD_GATEWAY,
        )
    if not session:
        # The answer to ``initialize`` is what starts a session.
        name_given, asked = conversation.client_name, conversation.asked_for_tools
        called, opened, notes = conversation.called, conversation.open, conversation.window
        conversation = find(upstream.headers.get("mcp-session-id"))
        conversation.window = notes
        conversation.open.update(opened)
        conversation.client_name = conversation.client_name or name_given
        conversation.asked_for_tools |= asked
        conversation.called |= called
        if body:
            recorder.record(conversation, body, from_agent=True, rulings=check.rulings)

    content_type = upstream.headers.get("content-type", "").split(";")[0].strip().lower()
    streaming = content_type == "text/event-stream"
    readable = content_type in ("text/event-stream", "application/json")
    # Only the answer to this request, which ends, never the stream that a GET opens.
    calling = request.method == "POST" and bool(conversation.called) and b'"tools/call"' in body
    if (conversation.asked_for_tools or calling) and readable:
        return await _answer_whole(upstream, conversation, guard, recorder, streaming)

    async def stream() -> AsyncIterator[bytes]:
        try:
            chunks: AsyncIterator[bytes] = upstream.aiter_raw()
            if readable:
                chunks = _noted(chunks, conversation, guard, recorder, streaming)
            async for chunk in chunks:
                yield chunk
        finally:
            await upstream.aclose()

    response = StreamingResponse(stream(), status_code=upstream.status_code)
    # Assigned directly because a header such as Set-Cookie can occur more than once.
    response.raw_headers = _forwardable(upstream.headers, "date", "server")
    return response
