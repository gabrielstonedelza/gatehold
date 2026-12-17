"""Kill switches (addendum 01, A5)."""

import json
import threading
import time

import pytest
from fastapi.testclient import TestClient

from gatehold.config import Settings
from gatehold.control import SwitchScope
from gatehold.events import Decision, ServerStatus, Transport
from gatehold.policy.guard import Guard, Snapshot, Switch
from gatehold.proxy.conversation import Conversation
from gatehold.store.models import Role
from gatehold.store.store import Store
from tests.unit.people import person
from tests.unit.test_inventory import Agent, client, tool

__all__ = ["client"]


def conversation(agent: str = "claude-code", session: str = "s-9") -> Conversation:
    found = Conversation(
        server_id="srv-1",
        server_name="files",
        transport=Transport.STDIO,
        target="run",
        host="h",
        client_name=agent,
    )
    found.session_id = session
    return found


def call(request_id: object = 1, method: str = "tools/call") -> bytes:
    message: dict[str, object] = {"jsonrpc": "2.0", "method": method}
    if request_id is not None:
        message["id"] = request_id
    if method == "tools/call":
        message["params"] = {"name": "read", "arguments": {}}
    return json.dumps(message).encode()


def guard(*switches: Switch) -> Guard:
    snapshot = Snapshot(
        policies=[], server_status=ServerStatus.APPROVED, tools={}, switches=list(switches)
    )
    return Guard(lambda _: snapshot, "auto")


@pytest.mark.parametrize(
    ("scope", "target", "stopped"),
    [
        (SwitchScope.GLOBAL, None, True),
        (SwitchScope.SERVER, "srv-1", True),
        (SwitchScope.SERVER, "srv-2", False),
        (SwitchScope.AGENT, "AGENT", True),
        (SwitchScope.AGENT, "someone-else", False),
        (SwitchScope.SESSION, "s-9", True),
        (SwitchScope.SESSION, "s-8", False),
    ],
)
def test_each_switch_stops_what_it_covers(
    scope: SwitchScope, target: str | None, stopped: bool
) -> None:
    who = conversation()
    target = who.agent_id if target == "AGENT" else target
    switch = Switch(id="k", scope=scope, target_id=target, reason="Leaking files")
    check = guard(switch).check(call(), who)
    assert check.blocked is stopped
    if stopped:
        (ruling,) = check.rulings
        assert ruling.decision is Decision.BLOCK and ruling.ref
        error = json.loads(check.reply or b"")["error"]
        assert error["message"].startswith("Gatehold stopped this: a kill switch is engaged for ")
        assert "Reason: Leaking files" in error["message"]


def test_a_stopped_agent_may_still_say_things_that_need_no_answer() -> None:
    everyone = guard(Switch(id="k", scope=SwitchScope.GLOBAL))
    cancelled = call(None, "notifications/cancelled")
    assert not everyone.check(cancelled, conversation()).blocked
    assert everyone.check(call(2, "resources/read"), conversation()).blocked


def test_a_call_that_waited_is_stopped_if_its_server_was_blocked_meanwhile() -> None:
    blocked = Snapshot(policies=[], server_status=ServerStatus.BLOCKED, tools={}, switches=[])
    message = Guard(lambda _: blocked, "auto").stopped(conversation())
    assert message == "Gatehold blocked the MCP server 'files'."
    assert guard().stopped(conversation()) is None


def store_of(client: TestClient) -> Store:
    store: Store = client.app.state.store  # type: ignore[attr-defined]
    return store


def test_engaging_and_releasing(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    agent = Agent(client)
    agent.list_tools(tool())
    agent_id = agent.conversation.agent_id
    analyst = person(client, Role.ANALYST)
    admin = person(client, Role.ADMIN)

    engaged = analyst.post(
        "/api/kill-switches", json={"scope": "agent", "target_id": agent_id, "reason": "Odd"}
    )
    assert engaged.status_code == 201, engaged.text
    switch = engaged.json()
    assert (switch["engaged_by"], switch["released_at"]) == ("analyst@example.com", None)
    # Once is enough.
    again = analyst.post("/api/kill-switches", json={"scope": "agent", "target_id": agent_id})
    assert again.json()["id"] == switch["id"]
    assert [one["id"] for one in client.get("/api/kill-switches").json()] == [switch["id"]]
    (stored,) = store_of(client).policies.snapshot("s").switches
    assert (stored.scope, stored.target_id, stored.reason) == ("agent", agent_id, "Odd")

    refused = analyst.post("/api/kill-switches", json={"scope": "agent", "target_id": "nobody"})
    assert refused.status_code == 404
    refused = analyst.post("/api/kill-switches", json={"scope": "global", "target_id": "x"})
    assert refused.status_code == 422

    release = f"/api/kill-switches/{switch['id']}/release"
    assert analyst.post(release).status_code == 403
    settings: Settings = client.app.state.settings  # type: ignore[attr-defined]
    monkeypatch.setattr(settings, "step_up_minutes", 0)
    assert admin.post(release).json()["detail"]["needs"] == "step_up"
    monkeypatch.setattr(settings, "step_up_minutes", 5)
    released = admin.post(release)
    assert released.json()["released_by"] == "admin@example.com"
    assert admin.post(release).status_code == 409
    assert client.get("/api/kill-switches").json() == []
    assert len(client.get("/api/kill-switches?engaged=false").json()) == 1
    assert store_of(client).policies.snapshot("s").switches == []

    actions = [entry["action"] for entry in client.get("/api/audit").json()]
    assert actions.count("kill_switch.engage") == 1
    assert actions.count("kill_switch.release") == 1


def test_waiting_wrappers_learn_of_a_switch_at_once(client: TestClient, settings: Settings) -> None:
    Agent(client).list_tools(tool())
    ingest = {"Authorization": f"Bearer {settings.load_ingest_token()}"}
    first = client.get("/api/policies/snapshot?server_id=s", headers=ingest)
    etag = first.headers["etag"]
    unchanged = client.get(
        "/api/policies/snapshot?server_id=s&wait=0.3", headers={**ingest, "If-None-Match": etag}
    )
    assert unchanged.status_code == 304

    def engage() -> None:
        time.sleep(0.3)
        store_of(client).switches.engage(SwitchScope.GLOBAL, None, "", actor="test")

    threading.Thread(target=engage).start()
    started = time.monotonic()
    changed = client.get(
        "/api/policies/snapshot?server_id=s&wait=20", headers={**ingest, "If-None-Match": etag}
    )
    assert changed.status_code == 200
    assert time.monotonic() - started < 3
    assert changed.json()["switches"][0]["scope"] == "global"
