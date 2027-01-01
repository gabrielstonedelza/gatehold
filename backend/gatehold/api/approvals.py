"""Calls that wait for a person (addendum 01, A3).

``/approval-requests`` is for ``gatehold wrap``, with the token that lets it submit events:
it asks, then waits for the decision. ``/approvals`` is for people: analysts and administrators
decide, viewers only look.
"""

import time
from datetime import datetime, timedelta
from typing import Annotated

import anyio
from anyio import to_thread
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlmodel import Session as DbSession

from gatehold.api.auth import Analyst, Viewer, check_bearer
from gatehold.config import Settings
from gatehold.control import ApprovalDecision, RequestState
from gatehold.events import Asked, Direction, Earlier, SessionInfo
from gatehold.store.approvals import BoundError, DecidedError, NoServerError
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import Agent, ApprovalRequest, CodeChange, McpServer, Repo, now
from gatehold.store.store import Store

router = APIRouter()

STEP = 0.1
RECENT_CALLS = 10
NOTIFICATION = "computer notification"
"""Who decided, if somebody rejected a request without opening the console."""


def _store(request: Request) -> Store:
    store: Store = request.app.state.store
    return store


Stored = Annotated[Store, Depends(_store)]


# --- For gatehold wrap


class AskBody(BaseModel):
    session: SessionInfo
    tool: str = Field(max_length=500)
    args_redacted: str = Field(default="", max_length=20_000)
    args_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    reason: str = Field(max_length=1000)
    risk_summary: str = Field(default="", max_length=2000)
    rule_id: str | None = Field(default=None, max_length=100)
    policy: str | None = Field(default=None, max_length=100)
    timeout_s: int | None = Field(default=None, ge=10, le=86_400)
    left_out: int = Field(default=0, ge=0)
    bound: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    sends_to: tuple[Annotated[str, Field(max_length=500)], ...] = Field(default=(), max_length=50)
    earlier: tuple[Earlier, ...] = Field(default=(), max_length=20)


class Waiting(BaseModel):
    id: str
    state: RequestState
    seconds_left: float


def _waiting(request: ApprovalRequest) -> Waiting:
    passed = (now() - request.ts).total_seconds()
    return Waiting(
        id=request.id, state=request.state, seconds_left=max(0.0, request.timeout_s - passed)
    )


@router.post("/approval-requests", include_in_schema=False)
async def ask(body: AskBody, request: Request, store: Stored) -> Waiting:
    check_bearer(request, request.app.state.ingest_token)
    asked = Asked(
        **body.model_dump(exclude={"session", "earlier"}),
        session=body.session,
        earlier=body.earlier,
    )
    found = await to_thread.run_sync(store.approvals.ask, asked)
    return _waiting(found)


@router.get("/approval-requests/{request_id}", include_in_schema=False)
async def wait(
    request_id: str,
    request: Request,
    store: Stored,
    wait: Annotated[float, Query(ge=0, le=30)] = 0,
) -> dict[str, str]:
    """The state, once it is decided or after ``wait`` seconds. Waiting takes no thread."""
    check_bearer(request, request.app.state.ingest_token)
    deadline = time.monotonic() + wait
    while True:
        state = store.approvals.state(request_id)
        if state is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "No such request.")
        if state is not RequestState.PENDING or time.monotonic() >= deadline:
            return {"id": request_id, "state": state.value}
        if await request.is_disconnected():
            return {"id": request_id, "state": state.value}
        await anyio.sleep(STEP)


@router.post("/approval-requests/{request_id}/take", include_in_schema=False)
def take(request_id: str, request: Request, store: Stored) -> dict[str, bool]:
    """Before the call goes on. An approval lets one call out."""
    check_bearer(request, request.app.state.ingest_token)
    return {"taken": store.approvals.take(request_id)}


@router.post("/approval-requests/{request_id}/reject", include_in_schema=False)
def reject(request_id: str, request: Request, store: Stored) -> dict[str, str]:
    """From the notification on a person's computer. There is no such way to approve: agents can
    read the token that this takes."""
    check_bearer(request, request.app.state.ingest_token)
    try:
        decided = store.approvals.decide(request_id, ApprovalDecision.DENY, actor=NOTIFICATION)
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such request.") from None
    except DecidedError as error:
        raise HTTPException(status.HTTP_409_CONFLICT, f"It is {error} already.") from None
    return {"id": decided.id, "state": decided.state.value}


@router.get("/notifications/console", include_in_schema=False)
def console(request: Request) -> dict[str, str]:
    """Where a notification leads to."""
    check_bearer(request, request.app.state.ingest_token)
    settings: Settings = request.app.state.settings
    return {"address": str(settings.console_url).rstrip("/")}


# --- For people


class RecentCall(BaseModel):
    id: str
    ts: datetime
    tool: str | None
    decision: str | None


class ApprovalView(BaseModel):
    id: str
    ts: datetime
    expires_at: datetime
    agent_id: str
    agent: str
    session_id: str
    server_id: str | None
    """Missing for a change to code."""
    server: str
    code_change_id: str | None
    tool_name: str
    args_redacted: str
    reason: str
    risk_summary: str
    rule_id: str | None
    policy: str | None
    state: RequestState
    for_session: bool
    left_out: int
    """Characters of the arguments that are not shown."""
    bound: bool
    """It waits because of what the agent read before, and can only be approved once."""
    sends_to: list[str]
    earlier: list[Earlier]
    """What the agent read before, which is why this call waits."""
    decided_by: str | None
    decided_at: datetime | None
    recent: list[RecentCall] = []
    """Other calls of the session, newest first. Only for one request at a time."""


class Decide(BaseModel):
    decision: ApprovalDecision


def _views(store: Store, found: list[ApprovalRequest]) -> list[ApprovalView]:
    with DbSession(store.database) as db:
        agents = {r.agent_id: db.get(Agent, r.agent_id) for r in found}
        repos = {
            r.id: repo.name
            for r in found
            if r.code_change_id
            and (change := db.get(CodeChange, r.code_change_id))
            and (repo := db.get(Repo, change.repo_id))
        }
        servers = {r.server_id: db.get(McpServer, r.server_id) for r in found if r.server_id}
    views = []
    for r in found:
        agent = agents[r.agent_id]
        server = servers.get(r.server_id) if r.server_id else None
        views.append(
            ApprovalView(
                **r.model_dump(exclude={"bound"}),
                bound=r.bound is not None,
                expires_at=r.ts + timedelta(seconds=r.timeout_s),
                agent=agent.name if agent else r.agent_id,
                server=server.name if server else repos.get(r.id) or r.server_id or "",
            )
        )
    return views


@router.get("/approvals")
def list_approvals(
    _: Viewer, store: Stored, state: Annotated[RequestState | None, Query()] = None
) -> list[ApprovalView]:
    return _views(store, store.approvals.everyone(state))


@router.get("/approvals/{request_id}")
def get_approval(request_id: str, _: Viewer, store: Stored) -> ApprovalView:
    found = store.approvals.get(request_id.removeprefix("APR-"))
    if found is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such request.")
    (view,) = _views(store, [found])
    calls = store.events.search(
        limit=RECENT_CALLS,
        session_id=found.session_id,
        method="tools/call",
        direction=Direction.REQUEST,
    )
    view.recent = [
        RecentCall(
            id=event.id,
            ts=event.ts,
            tool=event.tool_name,
            decision=event.policy_decision.value if event.policy_decision else None,
        )
        for event in store.events.load(calls)
    ]
    return view


@router.post("/approvals/{request_id}/decide")
async def decide(
    request_id: str, change: Decide, principal: Analyst, store: Stored
) -> ApprovalView:
    try:
        decided = await to_thread.run_sync(
            lambda: store.approvals.decide(
                request_id.removeprefix("APR-"), change.decision, actor=principal.actor
            )
        )
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such request.") from None
    except NoServerError:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "Only a tool can be approved for an hour."
        ) from None
    except BoundError:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "This call waits because of what the agent read before. Approve it once: later calls "
            "could carry that.",
        ) from None
    except DecidedError as error:
        raise HTTPException(status.HTTP_409_CONFLICT, f"It is {error} already.") from None
    (view,) = _views(store, [decided])
    return view
