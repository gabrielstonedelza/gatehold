"""What the console says of policies that depend on what was read before: where they apply, what a
trial found, and notes of which something is missing."""

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from gatehold.policy import notefile
from gatehold.policy import store as policy_store
from gatehold.policy.processes import Found, Process
from gatehold.policy.window import Note, Window
from gatehold.store import models
from gatehold.store.coverage import AgentCoverage, Coverage
from gatehold.store.models import Role
from gatehold.store.store import Store
from tests.unit.people import person
from tests.unit.test_chain import LIKELY, OUT
from tests.unit.test_chain_api import use, window
from tests.unit.test_inventory import client

__all__ = ["client"]

WATCH = LIKELY.replace("enforce", "monitor")


class Clock:
    def __init__(self) -> None:
        self.at = models.now()

    def __call__(self) -> datetime:
        return self.at


def wrapper(coverage: Coverage, name: str, **more: Any) -> None:
    about = {"id": name, "host": "laptop", "server": name, "looked": True}
    coverage.wrapper(json.dumps({**about, **more}))


def said(coverage: Coverage) -> dict[str, tuple[bool, str]]:
    return {one.name: (one.covered, one.says) for one in coverage.agents()}


def test_what_each_agent_is_covered_for() -> None:
    clock = Clock()
    coverage = Coverage(clock)
    assert coverage.agents() == []
    wrapper(coverage, "files", window="1", kind="Claude Code")
    covered, says = said(coverage)["Claude Code"]
    assert not covered and "gatehold install claude-code" in says and "own tools" in says
    coverage.hook("laptop", None)  # from before it said anything
    assert "older Gatehold" in said(coverage)["Claude Code"][1]
    coverage.hook("laptop", "2; settings=1")  # the program is new, the settings are not
    assert "older Gatehold" in said(coverage)["Claude Code"][1]
    coverage.hook("laptop", "2; settings=2")
    assert coverage.agents() == [
        AgentCoverage(name="Claude Code", host="laptop", covered=True, says="Everything.")
    ]
    wrapper(coverage, "mail", window="2", kind="VS Code")
    assert said(coverage)["VS Code"] == (
        False, "Only servers through Gatehold, not its own tools.",
    )  # fmt: skip
    clock.at += timedelta(seconds=61)  # it asks more often than that
    assert list(said(coverage)) == ["Claude Code"]
    clock.at += timedelta(days=1)
    assert coverage.agents() == []


def test_programs_in_between_are_named() -> None:
    """Attack 36. And clean session 18: windows that are known are nothing to warn about."""
    coverage = Coverage()
    coverage.hook("laptop", "2; settings=2")
    for name, number in (("files", "1"), ("mail", "1"), ("chat", "2")):
        wrapper(coverage, name, window=number, kind="Claude Code")
    assert all(one.covered for one in coverage.agents())
    wrapper(coverage, "db", window=None, kind="Claude Code", launcher="start.sh", above=True)
    (gap,) = [one for one in coverage.agents() if not one.covered]
    # Added to the known agents, it would be a window of its own, and miss what was read.
    assert "Start db without start.sh" in gap.says and "KNOWN_AGENTS" not in gap.says
    wrapper(coverage, "db", window=None, launcher="my_agent.py")
    (gap,) = [one for one in coverage.agents() if not one.covered]
    assert "add it to GATEHOLD_KNOWN_AGENTS" in gap.says
    wrapper(coverage, "db", window="1", kind="Claude Code", older=True, folder="api")
    (gap,) = [one for one in coverage.agents() if not one.covered]
    assert "folder api" in gap.says and "older Gatehold" in gap.says
    wrapper(coverage, "db", looked=False)  # it has only just started
    assert all(one.covered for one in coverage.agents())


def test_agents_that_only_use_remote_servers() -> None:
    coverage = Coverage()
    coverage.over_http("this computer", Found(Process(1, "a"), "Codex"))
    assert said(coverage)["Codex"][0] is False
    coverage.over_http("172.17.0.1", Found())
    coverage.over_http("this computer", Found(launcher="nginx"))
    found = " ".join(one.says for one in coverage.agents())
    assert "in Docker" in found and "nginx" in found


@pytest.mark.parametrize("says", ["", "{", "[]", '{"id": 5}', '{"id": "%s"}' % ("x" * 400)])
def test_what_cannot_be_understood_is_no_agent(says: str) -> None:
    coverage = Coverage()
    coverage.wrapper(says)
    coverage.hook("laptop", "two")
    assert coverage.agents() == []


def listed(client: TestClient) -> Any:
    return client.get("/api/policies").json()


def test_it_is_said_wherever_policies_are(client: TestClient) -> None:
    store: Store = client.app.state.store  # type: ignore[attr-defined]
    assert "coverage" not in listed(client)
    assert "policies_everywhere" not in client.get("/api/health").json()
    client.put("/api/policies/hold-sends", content=WATCH)
    assert client.get("/api/overview").json()["policies_everywhere"] is None  # only watches
    client.put("/api/policies/hold-sends", content=LIKELY, params={"allow_untested": True})
    store.coverage.hook("laptop", "2; settings=2")
    for path in ("health", "overview"):
        assert client.get(f"/api/{path}").json()["policies_everywhere"] is True, path
    assert listed(client)["coverage"]["everywhere"] is True
    says = json.dumps({"id": "w", "host": "laptop", "server": "x", "looked": True,
                       "window": "3", "kind": "Codex"})  # fmt: skip
    token = client.app.state.ingest_token  # type: ignore[attr-defined]
    asked = client.get(
        "/api/policies/snapshot",
        params={"server_id": "x", "understands": "chain"},
        headers={"Authorization": f"Bearer {token}", "X-Gatehold-Wrapper": says},
    )
    assert asked.status_code == 200
    for path in ("health", "overview"):
        assert client.get(f"/api/{path}").json()["policies_everywhere"] is False, path
    coverage = listed(client)["coverage"]
    assert not coverage["everywhere"]
    assert [one["name"] for one in coverage["agents"]] == ["Claude Code", "Codex"]
    assert "laptop" not in client.get("/api/health").text  # anybody can read that


def test_enforcing_needs_a_trial(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    url = "/api/policies/hold-sends"
    clock = Clock()
    for module in (policy_store, models):
        monkeypatch.setattr(module, "now", clock)
    monkeypatch.setattr("gatehold.store.options.now", clock)
    monkeypatch.setattr("gatehold.api.policies.now", clock)
    began = clock.at
    clock.at -= timedelta(days=3)
    client.post("/api/policies/test", content=LIKELY)
    refused = client.put(url, content=LIKELY)
    assert refused.status_code == 409 and "watch for a day" in refused.json()["detail"]
    assert client.put(url, content=WATCH).status_code == 200
    trial = client.get(f"{url}/trial").json()
    assert not trial["ready"] and trial["asked"] == 0
    assert client.put(url, content=LIKELY).status_code == 409
    clock.at = began
    # Two of the three calls come after a read.
    files, mail = window(client, "process 1", "files", "mail")
    use(files, "read_file", {"path": "/app/.env"}, "A=1")
    for _ in range(2):
        use(mail, "send_email", OUT)
    trial = client.get(f"{url}/trial").json()
    assert trial["ready"] and trial["asked"] == 0  # these agents did not say what a policy did
    # Another policy than the one that watched.
    client.post("/api/policies/test", content=LIKELY.replace("likely", "possible"))
    assert client.put(url, content=LIKELY.replace("likely", "possible")).status_code == 409
    assert client.put(url, content=LIKELY).status_code == 200
    assert client.put(url, content=WATCH).status_code == 200
    assert client.put(url, content=LIKELY).status_code == 200  # since the first time
    assert client.get("/api/policies/nothing/trial").status_code == 404


def test_a_policy_without_reads_needs_no_trial(client: TestClient) -> None:
    text = (
        "{name: p, mode: enforce, action: block, conditions: {destination: {domain: evil.example}}}"
    )
    client.post("/api/policies/test", content=text)
    assert client.put("/api/policies/p", content=text).status_code == 200


def test_notes_of_which_something_is_missing(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = client.app.state.settings  # type: ignore[attr-defined]
    key = client.app.state.ingest_token.encode()  # type: ignore[attr-defined]
    folder: Path = settings.windows_dir
    url = "/api/policies/notes"
    assert client.get(url).json() == []
    process = Process(10, "a")
    open_window = Window.open(folder, process, key, found=Found(process, "Claude Code"))
    open_window.write(Note(1.0, "s", "files", "read_file", (), "x"))
    assert client.get(url).json() == []
    assert open_window.path
    (folder / "sessions").mkdir()
    session = folder / "sessions" / "abc.jsonl"
    session.write_text(json.dumps({"window": open_window.path.name, "since": 0}) + "\n")
    notefile.append(session, notefile.CHANGED)
    notefile.append(open_window.path, notefile.CHANGED)
    assert open_window.read().lost
    (one,) = client.get(url).json()
    assert (one["agent"], one["reads"]) == ("Claude Code", 1)
    clear = f"{url}/{one['id']}/clear"
    assert person(client, Role.ANALYST).post(clear).status_code == 403
    admin = person(client, Role.ADMIN)
    monkeypatch.setattr(settings, "step_up_minutes", 0)
    assert admin.post(clear).status_code == 403
    monkeypatch.undo()
    for path in ("..%2F..%2Fx", "nothing"):
        assert client.post(f"{url}/{path}/clear").status_code == 404
    assert client.post(clear).status_code == 204
    assert client.get(url).json() == [] and not open_window.read().lost
    assert not notefile.read(session.read_bytes(), key).lost  # both, or it would come back
    entry = client.get("/api/audit").json()[0]
    assert (entry["action"], entry["target"]) == ("notes.clear", f"window:{one['id']}")
