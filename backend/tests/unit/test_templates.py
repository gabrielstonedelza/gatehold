"""Profile templates (addendum 01, A14)."""

import pytest
from fastapi.testclient import TestClient

from gatehold.control import ProfileMode, RiskLevel
from gatehold.events import ClientType
from gatehold.governance import templates
from gatehold.policy.profile import Profile
from gatehold.store.models import Role
from tests.unit.people import person
from tests.unit.test_approvals import store_of
from tests.unit.test_inventory import Agent, client, tool

__all__ = ["client"]

SHIPPED = {
    "coding-agent",
    "support-agent",
    "research-readonly",
    "ops-agent-restricted",
    "data-analyst-readonly",
}


def test_the_templates_that_ship() -> None:
    found = templates.templates()
    assert set(found) == SHIPPED
    for template in found.values():
        assert template.rules and template.caps, template.id
        # Valid as a profile, with data scopes that exist.
        profile = Profile(rules=template.rules)
        assert profile.unknown_scopes({"secrets": [], "hr": [], "finance": []}) == []
    assert all(t.approvals for t in found.values() if t.id != "research-readonly")


@pytest.mark.parametrize(
    ("client", "risk", "expected"),
    [
        (ClientType.CLAUDE_CODE, RiskLevel.LOW, "coding-agent"),
        (ClientType.CURSOR, None, "coding-agent"),
        (ClientType.CURSOR, RiskLevel.CRITICAL, "research-readonly"),
        (ClientType.CUSTOM, RiskLevel.LOW, "support-agent"),
        (ClientType.CUSTOM, RiskLevel.HIGH, "ops-agent-restricted"),
        (ClientType.UNKNOWN, RiskLevel.CRITICAL, "research-readonly"),
    ],
)
def test_the_risk_level_suggests_a_template(
    client: ClientType, risk: RiskLevel | None, expected: str
) -> None:
    assert templates.suggest(client, risk) == expected


def test_applying_a_template_makes_a_learning_profile(client: TestClient) -> None:
    agent = Agent(client)
    agent.list_tools(tool())
    agent_id = agent.conversation.agent_id
    admin, analyst = person(client, Role.ADMIN), person(client, Role.ANALYST)
    assert len(analyst.get("/api/templates").json()) == 5
    suggested = analyst.get(f"/api/agents/{agent_id}/template").json()
    assert suggested["template_id"] == "coding-agent"
    assert "no risk level yet" in suggested["reason"]

    path = f"/api/agents/{agent_id}/template"
    assert analyst.post(path, json={"template_id": "coding-agent"}).status_code == 403
    assert admin.post(path, json={"template_id": "nope"}).status_code == 404
    applied = admin.post(path, json={"template_id": "coding-agent", "caps": True})
    assert applied.status_code == 200, applied.text
    profile = admin.get(f"/api/agents/{agent_id}/profile").json()
    assert profile["mode"] == "learning" and profile["template_id"] == "coding-agent"
    assert len(profile["rules"]) == len(templates.templates()["coding-agent"].rules)
    caps = [c for c in admin.get("/api/caps").json() if c["agent_id"] == agent_id]
    assert len(caps) == 2 and {c["action"] for c in caps} == {"alert"}

    # An enforced profile is not replaced behind anyone's back.
    store = store_of(client)
    store.profiles.put(agent_id, Profile(mode=ProfileMode.ENFORCE), actor="test")
    assert admin.post(path, json={"template_id": "support-agent"}).status_code == 409
    assert admin.get(f"/api/agents/{agent_id}/profile").json()["template_id"] == "coding-agent"
