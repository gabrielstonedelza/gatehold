from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from gatehold.api.app import create_app
from gatehold.config import Settings
from gatehold.policy.guard import Snapshot
from gatehold.policy.model import PolicyError
from gatehold.store.store import Store
from tests.unit.people import set_up
from tests.unit.test_inventory import Agent, client, tool
from tests.unit.test_policy import EXAMPLE

__all__ = ["client"]  # a fixture

NAME = "block-external-email-from-coding-agents"


def send(agent: Agent, to: str, hour: int = 0, **more: Any) -> None:
    arguments = {"to": to, **more}
    agent.exchange("tools/call", {"name": "send_email", "arguments": arguments}, {}, hour)


def put(client: TestClient, yaml: str, name: str = NAME, **query: Any) -> Any:
    return client.put(f"/api/policies/{name}", content=yaml, params=query)


def run_test(client: TestClient, yaml: str = "", **query: Any) -> Any:
    return client.post("/api/policies/test", content=yaml, params={"days": 365, **query})


def test_a_policy_must_be_tested_before_it_blocks(client: TestClient) -> None:
    assert put(client, EXAMPLE.format(mode="monitor")).status_code == 200
    assert client.get("/api/policies").json()["mode"] == "monitor"

    refused = put(client, EXAMPLE.format(mode="enforce"))
    assert refused.status_code == 409 and "Test this policy" in refused.json()["detail"]

    assert run_test(client).status_code == 200
    accepted = put(client, EXAMPLE.format(mode="enforce"))
    assert accepted.status_code == 200 and accepted.json()["tested"]
    assert client.get("/api/policies").json()["mode"] == "enforce"

    # A test says nothing about a policy that was changed afterwards.
    wider = EXAMPLE.format(mode="enforce").replace('"*gmail*send*"', '"*"')
    assert put(client, wider).status_code == 409
    assert put(client, wider, allow_untested=True).json()["tested"] is False

    assert client.delete(f"/api/policies/{NAME}").status_code == 204
    assert client.delete(f"/api/policies/{NAME}").status_code == 404
    assert client.get("/api/policies").json() == {"mode": "monitor", "policies": []}


def test_replay_shows_what_would_have_happened(client: TestClient) -> None:
    agent = Agent(client)
    send(agent, "ama@connectdevs.dev")
    send(agent, "x@evil.example", hour=1)
    send(agent, "y@evil.example", hour=2, body="long " * 20_000)
    other = Agent(client, "billing-bot")
    send(other, "z@evil.example")

    result = run_test(client, EXAMPLE.format(mode="monitor"), days=365).json()
    assert (result["calls"], result["blocked"], result["not_checked"]) == (4, 1, 1)
    assert result["policies"] == [{"policy": NAME, "decided": 1}]
    (sample,) = result["samples"]
    assert (sample["agent"], sample["tool"]) == ("claude-code", "send_email")
    assert "x@evil.example" in sample["arguments"]

    session = other.conversation.session_id
    assert run_test(client, EXAMPLE.format(mode="monitor"), session_id=session).json()["calls"] == 1
    assert run_test(client, "", session_id="nope").status_code == 404
    # Trying something out changes nothing.
    assert client.get("/api/policies").json()["policies"] == []


def test_replay_knows_about_secrets_and_risks(client: TestClient) -> None:
    agent = Agent(client)
    token = "ghp_" + "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0LmNbVc"
    send(agent, "a@b.example", body=token)
    command = {"name": "run_command", "arguments": {"command": "rm -rf ~"}}
    agent.exchange("tools/call", command, {}, hour=1)
    yaml = """
    - {name: secrets, action: block, conditions: {tags: "secret:*"}}
    - {name: risks, action: block, conditions: {risks: delete_tree}}
    """
    result = run_test(client, yaml)
    assert result.json()["policies"] == [
        {"policy": "secrets", "decided": 1},
        {"policy": "risks", "decided": 1},
    ]
    assert token not in result.text


def test_mistakes_are_explained(client: TestClient) -> None:
    wrong = put(client, "{name: p, action: deny, scope: {tools: x}}", "p")
    assert wrong.status_code == 422 and "action" in wrong.json()["detail"]
    assert put(client, EXAMPLE.format(mode="monitor"), "other").status_code == 422
    assert put(client, "", "p").status_code == 422
    assert run_test(client, "a: [").status_code == 422


def test_access(client: TestClient, settings: Settings) -> None:
    set_up(client)
    ingest = {"Authorization": f"Bearer {settings.load_ingest_token()}"}
    for headers in (ingest, {"Authorization": ""}):
        assert client.get("/api/policies", headers=headers).status_code == 401
        assert client.get("/api/events", headers=headers).status_code == 401
        assert client.post("/api/policies/test", headers=headers).status_code == 401
        assert client.put("/api/policies/p", content="x", headers=headers).status_code == 401
        assert client.delete("/api/policies/p", headers=headers).status_code == 401
    url = "/api/policies/snapshot?server_id=s"
    assert client.get(url).status_code == 401  # not for administrators either
    assert client.get(url, headers=ingest).status_code == 200


def test_snapshot_follows_every_change(client: TestClient, settings: Settings) -> None:
    ingest = {"Authorization": f"Bearer {settings.load_ingest_token()}"}

    def snapshot(**headers: str) -> Any:
        return client.get("/api/policies/snapshot?server_id=s", headers={**ingest, **headers})

    first = snapshot().json()
    assert {name: first[name] for name in ("policies", "server_status", "tools")} == {
        "policies": [],
        "server_status": "unapproved",
        "tools": {},
    }
    assert first["tool_approval"] == "monitor"
    assert first["scopes"]["secrets"][0] == "secret:*"
    Agent(client).list_tools(tool())
    listed = snapshot().json()["tools"]["search"]
    assert "approved" not in listed
    # Wrappers have to understand it, whatever is left out.
    put(client, EXAMPLE.format(mode="monitor"))
    received = Snapshot.model_validate_json(snapshot().content)
    assert received.tools["search"].approved is None
    assert [policy.name for policy in received.policies] == [NAME]
    client.delete(f"/api/policies/{NAME}")

    revision = client.get("/api/servers/s").json()["revision"]
    client.patch("/api/servers/s", json={"status": "approved", "revision": revision})
    approved = snapshot()
    assert approved.json()["server_status"] == "approved"
    assert approved.json()["tools"]["search"]["approved"] == listed["current"]
    assert snapshot(**{"If-None-Match": approved.headers["etag"]}).status_code == 304

    client.patch("/api/servers/s", json={"status": "blocked"})
    put(client, EXAMPLE.format(mode="monitor"))
    changed = snapshot(**{"If-None-Match": approved.headers["etag"]})
    assert changed.json()["server_status"] == "blocked"
    assert [policy["name"] for policy in changed.json()["policies"]] == [NAME]


# --- Policy files


@pytest.fixture
def files(tmp_path: Path, settings: Settings) -> Path:
    settings.policies = tmp_path / "policies"
    settings.policies.mkdir()
    (settings.policies / "mail.yaml").write_text(EXAMPLE.format(mode="enforce"))
    (settings.policies / ".mail.yaml.swp").write_text("rubbish: [")
    return settings.policies


@pytest.fixture
def with_files(files: Path, settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings)) as client:
        client.headers["Authorization"] = f"Bearer {settings.load_admin_token()}"
        yield client


def test_policies_from_files(with_files: TestClient, files: Path) -> None:
    (view,) = with_files.get("/api/policies").json()["policies"]
    assert view["from_file"]
    for response in (
        put(with_files, EXAMPLE.format(mode="monitor")),
        with_files.delete(f"/api/policies/{NAME}"),
    ):
        assert response.status_code == 409 and "file" in response.json()["detail"]


def test_a_broken_file_changes_nothing_but_is_reported(with_files: TestClient, files: Path) -> None:
    store: Store = with_files.app.state.store  # type: ignore[attr-defined]
    (files / "more.yaml").write_text("{name: p, action: deny}")
    store.policies.reload()
    listed = with_files.get("/api/policies").json()
    assert listed["mode"] == "enforce" and "more.yaml" in listed["problem"]
    health = with_files.get("/api/health")
    assert (health.status_code, health.json()["status"]) == (200, "error")
    store.policies.reload()
    assert with_files.get("/api/policies").json()["problem"]

    (files / "more.yaml").write_text("{name: p, action: alert, scope: {tools: x}}")
    store.policies.reload()
    listed = with_files.get("/api/policies").json()
    assert "problem" not in listed and len(listed["policies"]) == 2

    (files / "more.yaml").write_text("rubbish: [")
    store.policies.reload()
    assert "problem" in with_files.get("/api/policies").json()
    (files / "more.yaml").unlink()
    store.policies.reload()
    listed = with_files.get("/api/policies").json()
    assert "problem" not in listed and len(listed["policies"]) == 1


def test_the_server_does_not_start_with_broken_files(files: Path, settings: Settings) -> None:
    (files / "more.yaml").write_text("a: [")
    with pytest.raises(PolicyError, match=r"more\.yaml"), TestClient(create_app(settings)):
        pass
    settings.policies = files / "missing.yaml"
    with pytest.raises(FileNotFoundError), TestClient(create_app(settings)):
        pass


def test_enforcing_a_policy_needs_step_up(client: TestClient) -> None:
    from gatehold.store.models import Role
    from tests.unit.people import person

    admin = person(client, Role.ADMIN)
    monitored = "{name: p, mode: monitor, action: block, scope: {tools: x}}"
    enforced = monitored.replace("monitor", "enforce")
    url = "/api/policies/p?allow_untested=true"
    settings = client.app.state.settings  # type: ignore[attr-defined]
    settings.step_up_minutes = 0
    assert admin.put(url, content=monitored).status_code == 200
    refused = admin.put(url, content=enforced)
    assert refused.status_code == 403 and refused.json()["detail"]["needs"] == "step_up"
    settings.step_up_minutes = 5
    assert admin.put(url, content=enforced).status_code == 200
    settings.step_up_minutes = 0
    # Already enforced: changing it otherwise does not ask again.
    assert admin.put(url, content=enforced.replace("x", "y")).status_code == 200
