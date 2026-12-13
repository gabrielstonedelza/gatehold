from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from tests.unit import test_inventory
from tests.unit.test_cases import attack
from tests.unit.test_detections import text
from tests.unit.test_inventory import Agent, client, tool
from tests.unit.test_policy_api import put

__all__ = ["client"]  # a fixture


@pytest.fixture
def today(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(test_inventory, "START", datetime.now(UTC) - timedelta(minutes=5))


@pytest.mark.usefixtures("today")
def test_overview(client: TestClient) -> None:
    empty = client.get("/api/overview").json()
    assert (empty["calls"], empty["blocked"], empty["active_agents"]) == (0, 0, 0)
    assert len(empty["days"]) == 14 and empty["attention"] == []

    attack(client)
    quiet = Agent(client, "cursor", "other")
    quiet.list_tools(tool())
    revision = client.get("/api/servers/other").json()["revision"]
    client.patch("/api/servers/other", json={"status": "approved", "revision": revision})
    quiet.list_tools(tool(description="Now different"))

    found = client.get("/api/overview").json()
    assert (found["calls"], found["blocked"], found["active_agents"]) == (3, 0, 2)
    assert [hour["calls"] for hour in found["hours"]] == [0] * 23 + [3]
    assert found["mode"] == "monitor"
    assert found["open_detections"]["critical"] >= 1
    assert found["attention"][0]["severity"] == "critical"
    total = sum(sum(day["severities"].values()) for day in found["days"])
    assert total == len(client.get("/api/detections").json())
    assert [(a["name"], a["calls"]) for a in found["agents"]] == [("claude-code", 3)]
    assert {(c["kind"], c["name"]) for c in found["changes"]} == {
        ("tool_changed", "search"),
        ("server_unapproved", "s"),
    }


def test_calls_come_with_their_answers(client: TestClient) -> None:
    agent = Agent(client)
    agent.exchange("tools/call", {"name": "one"}, text("first"))
    agent.exchange("tools/call", {"name": "two"}, text("second"), hour=1)
    agent.list_tools(tool())
    two, one = client.get("/api/calls").json()
    assert (one["tool_name"], two["tool_name"]) == ("one", "two")
    assert one["answer"]["latency_ms"] == 0 and one["answer"]["bytes_in"] > 0
    detail = client.get(f"/api/events/{one['id']}").json()
    assert "first" in detail["answer"]["result_redacted"]
    assert len(client.get("/api/calls", params={"limit": 1}).json()) == 1
    assert client.get("/api/calls", params={"decision": "block"}).json() == []


def test_search(client: TestClient) -> None:
    attack(client)
    Agent(client).list_tools(tool("send_email"))

    def kinds(q: str) -> set[str]:
        return {found["kind"] for found in client.get("/api/search", params={"q": q}).json()}

    assert kinds("CLAUDE") == {"agent"}
    assert "tool" in kinds("send_e")
    assert {"detection", "case"} <= kinds("inj") | kinds("GH-03")
    assert kinds("%") == kinds("no such thing") == set()
    assert client.get("/api/search", params={"q": ""}).status_code == 422


def test_filters_and_validation(client: TestClient) -> None:
    attack(client)
    both = client.get("/api/detections", params={"severity": ["critical", "high"]}).json()
    assert {d["severity"] for d in both} == {"critical", "high"}
    tomorrow = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    assert client.get("/api/detections", params={"since": tomorrow}).json() == []
    assert client.get("/api/detections", params={"until": tomorrow}).json() != []
    good = "{name: p, action: alert, scope: {tools: x}}"
    checked = client.post("/api/policies/validate", content=good)
    assert checked.json()[0]["name"] == "p"
    assert client.post("/api/policies/validate", content="{name: p}").status_code == 422
    assert client.get("/api/policies").json()["policies"] == []
    assert put(client, good, "p").json()["tested"] is False
    assert client.get("/api/settings").json()["retention_days"] == 30
