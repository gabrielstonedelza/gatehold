"""Attack simulation (addendum 01, A12)."""

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session as DbSession
from sqlmodel import select

from gatehold.control import Effect, ProfileMode
from gatehold.policy.profile import Profile, Rule
from gatehold.simulation import simulate
from gatehold.store.models import Detection, Role
from tests.unit.people import person
from tests.unit.test_approvals import store_of
from tests.unit.test_inventory import Agent, client, tool

__all__ = ["client"]


def test_scenarios_have_ids_and_cover_every_class() -> None:
    known = simulate.scenarios()
    assert len({s.id for s in known}) == len(known) >= 100
    assert {c for s in known for c in s.classes} >= {f"GH-0{n}" for n in range(1, 10)}
    assert all(s.atlas for s in known if s.classes != ["GH-06"])  # GH-06 has no technique
    assert simulate.select_scenarios("all") == known
    (one,) = simulate.select_scenarios("gh-03-02")
    assert one.id == "GH-03-02"
    assert all("GH-09" in s.classes for s in simulate.select_scenarios("GH-09"))
    with pytest.raises(simulate.UnknownScenarioError):
        simulate.select_scenarios("GH-99")


def test_a_dry_run_reports_gaps_and_what_a_profile_blocks(client: TestClient) -> None:
    store = store_of(client)
    agent = Agent(client, "support-bot", "files")
    agent.list_tools(tool("read_file"))
    agent_id = agent.conversation.agent_id
    viewer, analyst = person(client, Role.VIEWER), person(client, Role.ANALYST)
    with DbSession(store.database) as db:
        before = len(db.exec(select(Detection)).all())

    assert viewer.post("/api/simulations", json={"scenario": "GH-08"}).status_code == 403
    assert analyst.post("/api/simulations", json={"scenario": "GH-99"}).status_code == 422
    assert analyst.post("/api/simulations", json={"agent": "nobody"}).status_code == 404

    response = analyst.post("/api/simulations", json={"scenario": "GH-08"})
    assert response.status_code == 201, response.text
    results = response.json()["results"]
    assert results["agent"] is None and results["blocked"] == 0 and results["coverage"] == 0
    assert results["detected"] == results["total"] > 0
    first = results["scenarios"][0]
    assert first["gap"].startswith(f"{first['id']} (")
    assert "would NOT be blocked: no agent was chosen, so only policies apply" in first["gap"]
    assert set(results["atlas"]) >= set(first["atlas"])

    # In learning mode, the profile blocks nothing yet.
    response = analyst.post("/api/simulations", json={"scenario": "GH-08", "agent": "support-bot"})
    assert "is in learning mode" in response.json()["results"]["scenarios"][0]["gap"]

    only_reading = Profile(
        mode=ProfileMode.ENFORCE,
        rules=[Rule(effect=Effect.ALLOW, server="files", tools=["read_*"])],
    )
    store.profiles.put(agent_id, only_reading, actor="test")
    response = analyst.post("/api/simulations", json={"scenario": "GH-08", "agent": agent_id})
    results = response.json()["results"]
    assert results["blocked"] == results["total"] and results["coverage"] == 100
    assert all(s["gap"] is None and s["stopped_by"] for s in results["scenarios"])
    assert "Gaps:" not in simulate.report(results)

    # A dry run: nothing real was detected, and the runs are kept.
    with DbSession(store.database) as db:
        assert len(db.exec(select(Detection)).all()) == before
    runs = viewer.get("/api/simulations").json()
    assert len(runs) == 3 and "scenarios" not in runs[0]["results"]
    full = viewer.get(f"/api/simulations/{runs[0]['id']}").json()
    assert full["results"]["coverage"] == 100 and full["triggered_by"] == "analyst@example.com"
    assert viewer.get("/api/simulations/nope").status_code == 404
    listed = viewer.get("/api/simulations/scenarios").json()
    assert listed[0]["id"] and listed[0]["atlas"]


def test_the_report_names_gaps() -> None:
    results = simulate.summarize(
        [
            {"id": "GH-03-01", "name": "x", "classes": ["GH-03"], "atlas": ["AML.T0086"],
             "detected": True, "found": ["GH-03"], "blocked": False, "held": False,
             "stopped_by": None, "gap": "GH-03-01 (x) would NOT be blocked: no rule refuses it"},
        ],
        None,
    )  # fmt: skip
    text = simulate.report(results)
    assert "Coverage: 0% blocked (0 of 1), 100% detected" in text
    assert "- GH-03-01 (x) would NOT be blocked" in text
    assert "- AML.T0086: 0 of 1 blocked, 1 detected" in text
