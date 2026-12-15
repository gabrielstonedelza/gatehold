"""Usage caps (addendum 01, A5)."""

import json
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi.testclient import TestClient
from sqlmodel import Session as DbSession
from sqlmodel import select

from gatehold.control import CapAction, CapMetric, CapScope
from gatehold.events import Decision, EventBatch, ServerStatus, Transport
from gatehold.policy.caps import Cap, Exceeded, Meter
from gatehold.policy.guard import Guard, Snapshot
from gatehold.proxy.conversation import Conversation, Message
from gatehold.store.models import Detection, Role
from gatehold.store.store import Store
from tests.unit.people import person
from tests.unit.test_inventory import client

__all__ = ["client"]


def conversation(agent: str = "claude-code") -> Conversation:
    return Conversation(
        server_id="srv-1", server_name="files", transport=Transport.STDIO, target="run", host="h",
        client_name=agent,
    )  # fmt: skip


def call(tool: str = "read", request_id: int = 1, text: str = "") -> bytes:
    params = {"name": tool, "arguments": {"text": text}}
    message = {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": params}
    return json.dumps(message).encode()


def cap(**changes: Any) -> Cap:
    found: dict[str, Any] = {
        "id": "c1",
        "scope": CapScope.SESSION,
        "metric": CapMetric.CALLS,
        "window_s": 60,
        "limit": 3,
        "action": CapAction.BLOCK,
    }
    return Cap(**(found | changes))


def guard(*caps: Cap, exceeded: list[Exceeded] | None = None) -> Guard:
    snapshot = Snapshot(
        policies=[],
        server_status=ServerStatus.APPROVED,
        tools={},
        caps=list(caps),
        exceeded=exceeded or [],
    )
    return Guard(lambda _: snapshot, "auto")


def test_a_meter_counts_in_a_rolling_window() -> None:
    meter = Meter()
    for at, size, tool in [(0, 10, "a"), (30, 20, "b"), (50, 30, "a")]:
        meter.add(size, tool, at)
    assert meter.value(CapMetric.CALLS, 60, 55) == 3
    assert meter.value(CapMetric.BYTES_OUT, 60, 55) == 60
    assert meter.value(CapMetric.DISTINCT_TOOLS, 60, 55) == 2
    assert meter.value(CapMetric.CALLS, 60, 70) == 2  # the first one left the window
    assert meter.value(CapMetric.DISTINCT_TOOLS, 60, 55, plus=(1, "c")) == 3
    # Over a limit of 2 calls until the first leaves the window, at 60.
    assert meter.clear_after(cap(limit=2), 55) == 60
    assert meter.clear_after(cap(limit=1), 55) == 90
    assert meter.clear_after(cap(limit=5), 55) == 56


def test_a_session_cap_blocks_the_call_that_goes_over_it() -> None:
    who = conversation()
    checks = [guard(cap()).check(call(request_id=n), who) for n in range(4)]
    assert [c.blocked for c in checks] == [False, False, False, True]
    (ruling,) = checks[-1].rulings
    assert ruling.cap_triggered == "c1" and "cap:c1" in ruling.tags
    assert ruling.message == (
        "Gatehold blocked this call: this session went over a usage cap of "
        "3 tool calls in a minute."
    )
    # Blocked calls do not count, and other sessions have their own.
    assert who.meter.value(CapMetric.CALLS, 60) == 3
    assert not guard(cap()).check(call(), conversation()).blocked


def test_a_cap_that_alerts_lets_the_call_through_and_marks_it() -> None:
    who = conversation()
    alert = cap(action=CapAction.ALERT, metric=CapMetric.DISTINCT_TOOLS, limit=1)
    first = guard(alert).check(call("read"), who).rulings[0]
    second = guard(alert).check(call("write", 2), who).rulings[0]
    assert (first.decision, first.cap_triggered) == (Decision.ALLOW, None)
    assert (second.decision, second.cap_triggered) == (Decision.ALERT, "c1")
    # The event records which cap.
    observed = who.observe(Message(call("write", 2), True, datetime.now(UTC), 0, (second,)))
    assert observed.events[0].cap_triggered == "c1"


def test_caps_for_one_agent_leave_others_alone() -> None:
    mine = cap(agent_id=conversation("claude-code").agent_id, limit=1)
    assert guard(mine).check(call(), conversation("cursor")).rulings[0].cap_triggered is None
    who = conversation("claude-code")
    guard(mine).check(call(), who)
    assert guard(mine).check(call(request_id=2), who).blocked


def test_the_server_tells_proxies_about_caps_that_span_them() -> None:
    later = datetime.now(UTC) + timedelta(minutes=1)
    agent_cap = cap(scope=CapScope.AGENT)
    for_me = Exceeded(cap_id="c1", agent_id=conversation().agent_id, until=later)
    blocked = guard(agent_cap, exceeded=[for_me]).check(call(), conversation())
    assert blocked.blocked
    assert "this agent went over a usage cap" in blocked.rulings[0].message
    assert not guard(agent_cap, exceeded=[for_me]).check(call(), conversation("cursor")).blocked
    gone = Exceeded(cap_id="c1", agent_id=None, until=datetime.now(UTC) - timedelta(seconds=1))
    assert (
        not guard(cap(scope=CapScope.GLOBAL), exceeded=[gone]).check(call(), conversation()).blocked
    )


# --- In the server


def store_of(client: TestClient) -> Store:
    store: Store = client.app.state.store  # type: ignore[attr-defined]
    return store


def calls(who: Conversation, count: int) -> EventBatch:
    snapshot = Snapshot(policies=[], server_status=ServerStatus.APPROVED, tools={})
    guarded = Guard(lambda _: snapshot, "auto")
    batch = EventBatch()
    for number in range(count):
        raw = call(request_id=number)
        check = guarded.check(raw, who)
        found = who.observe(Message(raw, True, datetime.now(UTC), 0, check.rulings))
        batch.events += found.events
        batch.sessions = found.sessions
    return batch


def test_caps_per_agent_are_counted_in_the_server(client: TestClient) -> None:
    store = store_of(client)
    who = conversation()
    store.add(calls(who, 1))  # so that the agent is known
    admin = person(client, Role.ADMIN)
    body = {
        "scope": "agent",
        "agent_id": who.agent_id,
        "metric": "calls",
        "window_s": 3600,
        "limit": 3,
        "action": "block",
    }
    added = admin.post("/api/caps", json=body)
    assert added.status_code == 201, added.text
    view = added.json()
    assert view["description"] == "3 tool calls in an hour" and view["exceeded_until"] is None
    version = store.policies.version

    # Another session of the same agent, through another proxy.
    other = conversation()
    batch = calls(other, 4)
    store.add(batch)
    snapshot = store.policies.snapshot("srv-1")
    assert store.policies.version != version
    (exceeded,) = snapshot.exceeded
    assert exceeded.agent_id == who.agent_id
    assert exceeded.until > datetime.now(UTC) + timedelta(minutes=59)
    # Proxies refuse the next call.
    assert Guard(lambda _: snapshot, "auto").check(call(request_id=9), who).blocked
    assert admin.get("/api/caps").json()[0]["exceeded_until"] is not None

    marked = store.events.load(store.events.search(limit=10, session_id=other.session_id))
    assert [e.cap_triggered for e in sorted(marked, key=lambda e: e.ts)] == [
        None,
        None,
        None,
        view["id"],
    ]
    with DbSession(store.database) as db:
        (detection,) = db.exec(select(Detection).where(Detection.rule == "GH-06.usage_cap")).all()
    assert detection.title == "Usage cap exceeded"
    assert detection.explanation == "This agent went over a usage cap of 3 tool calls in an hour."
    assert detection.severity.value == "medium"

    # Sending the batch again changes nothing.
    store.add(batch)
    with DbSession(store.database) as db:
        assert db.exec(select(Detection).where(Detection.rule == "GH-06.usage_cap")).one()


def test_only_administrators_set_caps(client: TestClient) -> None:
    store = store_of(client)
    store.add(calls(conversation(), 1))
    admin, analyst = person(client, Role.ADMIN), person(client, Role.ANALYST)
    body = {"scope": "global", "metric": "bytes_out", "window_s": 60, "limit": 1000}
    assert analyst.post("/api/caps", json=body).status_code == 403
    assert admin.post("/api/caps", json={**body, "scope": "agent"}).status_code == 422
    assert admin.post("/api/caps", json={**body, "agent_id": "x"}).status_code == 422
    assert admin.post("/api/caps", json={**body, "window_s": 90_000}).status_code == 422
    missing = {**body, "scope": "agent", "agent_id": "nobody"}
    assert admin.post("/api/caps", json=missing).status_code == 404

    cap_id = admin.post("/api/caps", json=body).json()["id"]
    assert not store.policies.enforcing()
    changed = admin.put(f"/api/caps/{cap_id}", json={**body, "action": "block"}).json()
    assert changed["action"] == "block" and store.policies.enforcing()
    assert store.policies.snapshot("srv-1").caps[0].action is CapAction.BLOCK
    assert admin.put("/api/caps/nothing", json=body).status_code == 404
    assert admin.delete(f"/api/caps/{cap_id}").status_code == 204
    assert admin.get("/api/caps").json() == []
    actions = [entry["action"] for entry in client.get("/api/audit").json()]
    assert {"cap.set", "cap.delete"} <= set(actions)
