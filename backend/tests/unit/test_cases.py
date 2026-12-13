from typing import Any

import pytest
from fastapi.testclient import TestClient

from gatehold.store.models import Role
from tests.unit.people import person
from tests.unit.test_detections import INJECTED, TOKEN, detections, post, read
from tests.unit.test_inventory import Agent, client

__all__ = ["client"]  # a fixture


def attack(client: TestClient, name: str = "claude-code") -> None:
    agent = Agent(client, name)
    read(agent, "issue.md", INJECTED)
    read(agent, ".env", f"T={TOKEN}")
    post(agent, TOKEN)


def new_case(client: TestClient, **more: Any) -> Any:
    response = client.post("/api/cases", json={"title": "Odd behaviour", **more})
    assert response.status_code == 201, response.text
    return response.json()


def update(client: TestClient, case: Any, **change: Any) -> Any:
    return client.patch(f"/api/cases/{case['id']}", json=change)


def loose(client: TestClient) -> list[str]:
    return [d["id"] for d in detections(client) if d["case_id"] is None]


def test_an_attack_opens_a_case_by_itself(client: TestClient) -> None:
    attack(client)
    (case,) = client.get("/api/cases").json()
    assert case["title"] == "Probable prompt-injection-driven action"
    assert (case["severity"], case["status"], case["assignee"]) == ("critical", "new", None)
    detail = client.get(f"/api/cases/{case['id']}").json()
    classes = {d["class_code"] for d in detail["detection_list"]}
    assert {"GH-01", "GH-03"} <= classes
    assert case["detections"] == len(detail["detection_list"])


def test_lifecycle(client: TestClient) -> None:
    case = new_case(client)
    for status in ("triage", "investigating", "contained", "resolved", "closed"):
        assert update(client, case, status=status).json()["status"] == status
    assert update(client, case, status="triage").status_code == 409
    assert update(client, case, status="new").status_code == 409
    assert update(client, case, status="investigating").json()["status"] == "investigating"
    assert update(client, case, status="closed").status_code == 409
    assert update(client, case, status="odd").status_code == 422
    assert update(client, case, ai_summary="x").status_code == 422
    assert client.get("/api/cases/none").status_code == 404
    assert client.patch("/api/cases/none", json={}).status_code == 404


def test_resolving_a_case_resolves_its_detections(client: TestClient) -> None:
    attack(client)
    (case,) = client.get("/api/cases").json()
    inside = [d["id"] for d in detections(client, case_id=case["id"])]
    client.patch(f"/api/detections/{inside[0]}", json={"status": "false_positive"})
    outside = loose(client)
    update(client, case, status="resolved")
    statuses = {d["id"]: d["status"] for d in detections(client)}
    assert statuses[inside[0]] == "false_positive"
    assert {statuses[i] for i in inside[1:]} == {"resolved"}
    assert {statuses[i] for i in outside} <= {"open"}

    # The same thing happening again is news, and opens another case.
    attack(client)
    assert len(client.get("/api/cases").json()) == 2


def test_detections_can_be_moved(client: TestClient) -> None:
    attack(client)
    (automatic,) = client.get("/api/cases").json()
    free, taken = loose(client), detections(client, case_id=automatic["id"])
    assert free
    case = new_case(client, detection_ids=free)
    assert case["detections"] == len(free)
    severities = [d["severity"] for d in case["detection_list"]]
    order = ["critical", "high", "medium", "low", "info"]
    assert case["severity"] == min(severities, key=order.index)

    url = f"/api/cases/{case['id']}/detections"
    body = {"detection_ids": [taken[0]["id"]]}
    assert client.post(url, json=body).status_code == 409
    old = f"/api/cases/{automatic['id']}/detections/{taken[0]['id']}"
    assert client.delete(old).status_code == 200
    assert client.delete(old).status_code == 404
    assert client.post(url, json=body).json()["detections"] == len(free) + 1
    assert client.post(url, json={"detection_ids": ["none"]}).status_code == 404
    # All or nothing.
    before = len(client.get("/api/cases").json())
    both = {"title": "x", "detection_ids": [taken[1]["id"], "none"]}
    assert client.post("/api/cases", json=both).status_code in (404, 409)
    assert len(client.get("/api/cases").json()) == before


def test_assignment(client: TestClient) -> None:
    analyst = person(client, Role.ANALYST)
    person(client, Role.VIEWER)
    users = {u["email"]: u["id"] for u in client.get("/api/users").json()}
    people = analyst.get("/api/cases/assignees").json()
    assert [p["email"] for p in people] == ["analyst@example.com"]
    case = new_case(analyst)
    assert update(analyst, case, assignee=users["viewer@example.com"]).status_code == 409
    assert update(analyst, case, assignee="none").status_code == 409
    mine = users["analyst@example.com"]
    assigned = update(analyst, case, assignee=mine).json()
    assert assigned["assignee"]["email"] == "analyst@example.com"
    assert len(client.get("/api/cases", params={"assignee": mine}).json()) == 1
    assert client.get("/api/cases", params={"status": "closed"}).json() == []
    # What is not mentioned stays as it is.
    assert update(analyst, case, severity="low").json()["assignee"]["id"] == mine
    assert update(analyst, case, assignee=None).json()["assignee"] is None


def test_notes_and_timeline(client: TestClient) -> None:
    attack(client)
    (case,) = client.get("/api/cases").json()
    analyst = person(client, Role.ANALYST)
    url = f"/api/cases/{case['id']}"
    note = analyst.post(f"{url}/notes", json={"body": f"Found {TOKEN} in the issue"})
    assert note.status_code == 201
    assert note.json()["notes"][0]["author"] == "analyst@example.com"
    assert TOKEN not in note.text and "redacted" in note.text
    client.post(f"{url}/notes", json={"body": "By script"})
    update(analyst, case, status="triage", summary=f"It sent {TOKEN}")
    assert analyst.post(f"{url}/notes", json={"body": ""}).status_code == 422

    moments = analyst.get(f"{url}/timeline").json()
    assert [m["ts"] for m in moments] == sorted(m["ts"] for m in moments)
    kinds = [m["kind"] for m in moments]
    assert {"opened", "event", "detection", "note", "change"} == set(kinds)
    events = [m["data"]["id"] for m in moments if m["kind"] == "event"]
    assert len(events) == len(set(events))
    (changed,) = [m for m in moments if m["kind"] == "change"]
    assert changed["actor"] == "analyst@example.com"
    assert changed["data"]["status_before"] == "new"
    assert TOKEN not in str(moments)
    authors = [m["actor"] for m in moments if m["kind"] == "note"]
    assert authors == ["analyst@example.com", "admin-token"]


def test_report_cannot_be_forged_from_outside(client: TestClient) -> None:
    attack(client, "bot](http://evil.example)")
    (automatic,) = client.get("/api/cases").json()
    case = new_case(
        client,
        title="# [click](http://evil.example)\n## Status: closed <img src=x>",
        summary="```\n# Not a heading\n```",
    )
    url = f"/api/cases/{case['id']}"
    client.post(f"{url}/notes", json={"body": "````\n## Also not\n````"})
    response = client.get(f"{url}/report")
    assert response.headers["content-type"].startswith("text/markdown")
    assert "attachment" in response.headers["content-disposition"]
    report = response.text
    assert "[click](" not in report and "\\<img" in report
    assert "````text\n```\n# Not a heading\n```\n````" in report
    assert "`````text\n````\n## Also not\n````\n`````" in report
    headings = [line for line in report.splitlines() if line.startswith("## Status")]
    assert headings == []

    full = client.get(f"/api/cases/{automatic['id']}/report").text
    assert "GH-03" in full and "## Timeline" in full and TOKEN not in full


@pytest.mark.parametrize("tries", [2])
def test_events_can_be_browsed(client: TestClient, tries: int) -> None:
    for _ in range(tries):
        attack(client)
    everything = client.get("/api/events").json()
    assert len(everything) == 6 * tries
    assert "args_redacted" not in everything[0]
    pages: list[Any] = []
    where: dict[str, Any] = {}
    while page := client.get("/api/events", params={"limit": 5, **where}).json():
        pages += page
        where = {"before_ts": page[-1]["ts"], "before_id": page[-1]["id"]}
    assert [e["id"] for e in pages] == [e["id"] for e in everything]
    sent = client.get("/api/events", params={"tool_name": "http_request", "direction": "request"})
    detail = client.get(f"/api/events/{sent.json()[0]['id']}").json()
    assert "evil.example.net" in detail["event"]["args_redacted"]
    assert "GH-03" in {d["class_code"] for d in detail["detections"]}
    assert client.get("/api/events/none").status_code == 404
