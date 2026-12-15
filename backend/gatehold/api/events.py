"""Recorded MCP messages."""

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, status
from pydantic import AwareDatetime, BaseModel
from sqlmodel import col, select

from gatehold.api.auth import Viewer
from gatehold.api.detections import DetectionView
from gatehold.api.inventory import Db
from gatehold.events import Decision, Direction, Event
from gatehold.store.events import summary
from gatehold.store.models import Detection
from gatehold.store.store import Store

router = APIRouter(prefix="/events")
calls = APIRouter()


class EventView(BaseModel):
    """Without the content, which can be long."""

    id: str
    ts: datetime
    session_id: str
    agent_id: str
    server_id: str
    tool_name: str | None
    direction: Direction
    method: str
    bytes_in: int
    bytes_out: int
    latency_ms: float | None
    policy_decision: Decision
    sensitivity_tags: list[str]
    profile_decision: str | None = None
    matched_rule_id: str | None = None
    approval_request_id: str | None = None
    quarantine_action: str | None = None
    cap_triggered: str | None = None


class Answer(BaseModel):
    ts: datetime
    latency_ms: float | None
    bytes_in: int
    sensitivity_tags: list[str]


class CallView(EventView):
    answer: Answer | None
    """Missing for calls that were blocked, are still running, or were never answered."""


class EventDetail(BaseModel):
    event: Event
    answer: Event | None
    detections: list[DetectionView]


@router.get("")
def list_events(
    _: Viewer,
    request: Request,
    decision: Decision | None = None,
    agent_id: str | None = None,
    session_id: str | None = None,
    server_id: str | None = None,
    tool_name: str | None = None,
    method: str | None = None,
    direction: Direction | None = None,
    since: AwareDatetime | None = None,
    before_ts: AwareDatetime | None = None,
    before_id: str = "",
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[EventView]:
    """Newest first. For the next page, give the time and id of the last event of this one."""
    store: Store = request.app.state.store
    found = store.events.search(
        limit=limit,
        decision=decision,
        agent_id=agent_id,
        session_id=session_id,
        server_id=server_id,
        tool_name=tool_name,
        method=method,
        direction=direction,
        since=since,
        before=(before_ts, before_id) if before_ts else None,
    )
    return [EventView(**summary(event)) for event in store.events.load(found)]


@calls.get("/calls")
def list_calls(
    _: Viewer,
    request: Request,
    decision: Decision | None = None,
    agent_id: str | None = None,
    session_id: str | None = None,
    server_id: str | None = None,
    tool_name: str | None = None,
    since: AwareDatetime | None = None,
    before_ts: AwareDatetime | None = None,
    before_id: str = "",
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[CallView]:
    """Tool calls, each together with its answer. Newest first."""
    store: Store = request.app.state.store
    found = store.events.load(
        store.events.search(
            limit=limit,
            method="tools/call",
            direction=Direction.REQUEST,
            decision=decision,
            agent_id=agent_id,
            session_id=session_id,
            server_id=server_id,
            tool_name=tool_name,
            since=since,
            before=(before_ts, before_id) if before_ts else None,
        )
    )
    answers = store.events.answers(found)
    return [
        CallView(
            **summary(event),
            answer=Answer.model_validate(answers[event.id], from_attributes=True)
            if event.id in answers
            else None,
        )
        for event in found
    ]


@router.get("/{event_id}")
def get_event(event_id: str, _: Viewer, db: Db, request: Request) -> EventDetail:
    """One message with its redacted content, its answer, and what was detected in either."""
    store: Store = request.app.state.store
    found = store.events.load(store.events.search(limit=1, event_id=event_id))
    if not found:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    answer = store.events.answers(found).get(event_id)
    ids = {event_id, answer.id if answer else event_id}
    about = db.exec(
        select(Detection)
        .where(col(Detection.agent_id) == found[0].agent_id)
        .order_by(col(Detection.ts))
    )
    return EventDetail(
        event=found[0],
        answer=answer,
        detections=[
            DetectionView.model_validate(d) for d in about if ids & set(d.evidence_event_ids)
        ],
    )
