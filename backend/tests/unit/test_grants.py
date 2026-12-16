"""Temporary access (addendum 01, A8)."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient

from gatehold.control import ApprovalDecision, Effect, ProfileMode
from gatehold.events import Decision, ServerStatus
from gatehold.policy.guard import GrantRule, Guard, Snapshot
from gatehold.policy.model import parse
from gatehold.policy.profile import Profile, Rule
from gatehold.store import grants as grants_module
from gatehold.store import models
from gatehold.store.grants import GrantError
from gatehold.store.models import Role
from tests.unit.people import person
from tests.unit.test_approvals import asked, call, conversation, store_of
from tests.unit.test_inventory import Agent, client, tool

__all__ = ["client"]

READ_ONLY = Profile(mode=ProfileMode.ENFORCE, rules=[Rule(effect=Effect.ALLOW, tools=["read_*"])])


def snapshot(*grants: GrantRule) -> Snapshot:
    agent = conversation().agent_id
    return Snapshot(
        policies=[],
        server_status=ServerStatus.APPROVED,
        tools={},
        profiles={agent: READ_ONLY},
        grants={agent: list(grants)} if grants else {},
    )


def grant(
    tools: list[str], start: timedelta = timedelta(0), end: timedelta = timedelta(hours=1)
) -> GrantRule:
    moment = datetime.now(UTC)
    rule = Rule(id="grant:g-1", effect=Effect.ALLOW, tools=tools)
    return GrantRule(id="g-1", rule=rule, starts_at=moment + start, expires_at=moment + end)


def test_a_grant_allows_what_the_profile_does_not_while_it_lasts() -> None:
    check = Guard(lambda _: snapshot(), "auto").check(call("send_mail"), conversation())
    assert check.blocked

    check = Guard(lambda _: snapshot(grant(["send_*"])), "auto").check(
        call("send_mail"), conversation()
    )
    (ruling,) = check.rulings
    assert not check.blocked and ruling.decision is Decision.ALLOW
    assert (ruling.profile_decision, ruling.matched_rule_id, ruling.grant_id) == (
        "allow",
        "grant:g-1",
        "g-1",
    )

    # Not for other tools, and not before it starts or after it expires.
    for state in (
        snapshot(grant(["delete_*"])),
        snapshot(grant(["send_*"], start=timedelta(minutes=5))),
        snapshot(grant(["send_*"], start=-timedelta(hours=2), end=-timedelta(seconds=1))),
    ):
        assert Guard(fixed(state), "auto").check(call("send_mail"), conversation()).blocked


def fixed(state: Snapshot) -> Callable[[object], Snapshot]:
    return lambda _: state


def test_what_the_profile_allows_is_not_put_down_to_a_grant() -> None:
    check = Guard(lambda _: snapshot(grant(["*"])), "auto").check(call("read_file"), conversation())
    (ruling,) = check.rulings
    assert ruling.grant_id is None and ruling.matched_rule_id is None


def test_a_grant_does_not_get_past_a_policy() -> None:
    no_mail = "{name: no-mail, mode: enforce, action: block, scope: {tools: send_mail}}"
    state = snapshot(grant(["send_*"])).model_copy(update={"policies": parse(no_mail)})
    assert Guard(lambda _: state, "auto").check(call("send_mail"), conversation()).blocked


def test_granting_listing_and_revoking(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    agent = Agent(client)
    agent.list_tools(tool())
    agent_id = agent.conversation.agent_id
    analyst = person(client, Role.ANALYST)
    viewer = person(client, Role.VIEWER)
    path = f"/api/agents/{agent_id}/grants"
    given: dict[str, Any] = {
        "rule": {"effect": "allow", "server": "s", "tools": ["write"]},
        "minutes": 60,
    }

    assert viewer.post(path, json={**given, "reason": "Fix"}).status_code == 403
    assert analyst.post(path, json=given).status_code == 422  # a reason is required
    assert analyst.post(path, json={**given, "minutes": 10, "reason": "x"}).status_code == 422
    assert (
        analyst.post(path, json={**given, "minutes": 7 * 1440 + 1, "reason": "x"}).status_code
        == 422
    )
    assert (
        analyst.post("/api/agents/nobody/grants", json={**given, "reason": "x"}).status_code == 404
    )

    made = analyst.post(
        path, json={**given, "rule": {**given["rule"], "effect": "deny"}, "reason": "Release"}
    )
    assert made.status_code == 201, made.text
    view = made.json()
    assert view["rule"]["effect"] == "allow"  # always
    assert view["active"] and view["approved_by"] == "analyst@example.com"
    assert [one["id"] for one in viewer.get(path).json()] == [view["id"]]

    store = store_of(client)
    (granted,) = store.policies.snapshot(agent.conversation.server_id).grants[agent_id]
    assert granted.rule.id == f"grant:{view['id']}"
    assert store.policies.snapshot("elsewhere").grants == {}

    revoke = f"/api/grants/{view['id']}/revoke"
    assert viewer.post(revoke).status_code == 403
    assert analyst.post(revoke).json()["revoked_by"] == "analyst@example.com"
    assert analyst.post(revoke).status_code == 409
    assert viewer.get(path).json() == []
    assert len(viewer.get(f"{path}?past=true").json()) == 1
    assert store.policies.snapshot(agent.conversation.server_id).grants == {}

    actions = [entry["action"] for entry in client.get("/api/audit").json()]
    assert (actions.count("grant.create"), actions.count("grant.revoke")) == (1, 1)

    # Grants expire by themselves.
    store.grants.create(agent_id, Rule(effect=Effect.ALLOW), timedelta(minutes=15), "x", actor="a")
    later = models.now() + timedelta(minutes=16)
    monkeypatch.setattr(grants_module, "now", lambda: later)
    assert store.grants.of(agent_id) == []


def test_reasons_and_durations_are_checked(client: TestClient) -> None:
    store = store_of(client)
    agent = Agent(client)
    agent.list_tools(tool())
    rule = Rule(effect=Effect.ALLOW)
    with pytest.raises(GrantError):
        store.grants.create(agent.conversation.agent_id, rule, timedelta(hours=1), " ", actor="a")
    with pytest.raises(GrantError):
        store.grants.create(agent.conversation.agent_id, rule, timedelta(days=8), "x", actor="a")


def test_approving_for_an_hour_makes_a_grant(client: TestClient) -> None:
    store = store_of(client)
    request = store.approvals.ask(asked())
    store.approvals.decide(request.id, ApprovalDecision.APPROVE_HOUR, actor="ana")
    (made,) = store.grants.of(request.agent_id)
    assert made.rule == {"effect": "allow", "server": "s", "tools": ["send_mail"]}
    assert made.approval_request_id == request.id and made.approved_by == "ana"
    assert made.expires_at - made.starts_at == timedelta(hours=1)
