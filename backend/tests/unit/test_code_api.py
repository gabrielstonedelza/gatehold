"""Code Guard: reporting changes, and what people see of them."""

from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session as DbSession
from sqlmodel import select

from gatehold.codeguard.report import RepoInfo
from gatehold.codeguard.snapshots import Snapshots
from gatehold.store.code import keywords, located, remote
from gatehold.store.models import ApprovalRequest, AuditLog, CodeChange, Role, now
from gatehold.store.store import Store
from tests.unit.people import person, set_up, visitor
from tests.unit.test_inventory import client

__all__ = ["client"]

ROOT = "/Users/someone/work/shop"
REPO = {"root": ROOT, "host": "laptop", "home": "/Users/someone", "branch": "main"}
SESSION = {"client_session": "c-1"}


def store_of(client: TestClient) -> Store:
    store: Store = client.app.state.store  # type: ignore[attr-defined]
    return store


@pytest.fixture
def hook(client: TestClient) -> TestClient:
    """Sends reports, and may do nothing else."""
    sender = visitor(client)
    token = client.app.state.ingest_token  # type: ignore[attr-defined]
    sender.headers["Authorization"] = f"Bearer {token}"
    return sender


def report(hook: TestClient, *files: dict[str, Any], **other: Any) -> list[dict[str, Any]]:
    body = {"repo": REPO, "capture_point": "C1", "session": SESSION, "files": files, **other}
    answer = hook.post("/api/code/changes", json=body)
    assert answer.status_code == 200, answer.text
    found: list[dict[str, Any]] = answer.json()["changes"]
    return found


def test_a_change_is_recorded_and_shown(client: TestClient, hook: TestClient) -> None:
    prompt = {"host": "laptop", "session": SESSION, "prompt": "Fix the login date, please"}
    assert hook.post("/api/code/prompts", json=prompt).status_code == 204
    (judged,) = report(
        hook,
        {
            "path": f"{ROOT}/src/auth.py",
            "before": "a = 1\nb = 2\n",
            "edits": [{"old": "b = 2", "new": "b = 3"}],
        },
    )
    assert judged["decision"] == "allowed"
    assert judged["zones"] == ["auth"]
    assert judged["path"] == "src/auth.py"
    assert judged["reference"].startswith("CG-")

    (row,) = client.get("/api/code/changes").json()
    assert (row["lines_added"], row["lines_removed"], row["kind"]) == (1, 1, "modified")
    assert row["branch"] == "main"
    detail = client.get(f"/api/code/changes/{judged['reference']}").json()
    assert detail["id"] == row["id"] == client.get(f"/api/code/changes/{row['id']}").json()["id"]
    assert detail["diff_redacted"] == "@@ -1,2 +1,2 @@\n a = 1\n-b = 2\n+b = 3\n"
    assert detail["task_prompt"] == "Fix the login date, please"
    assert detail["findings"] == []

    # The agent is the one that its MCP calls would belong to.
    (agent,) = client.get("/api/agents").json()
    assert agent["name"] == "claude-code" and agent["id"] == row["agent_id"]
    (repo,) = client.get("/api/code/repos").json()
    assert (repo["name"], repo["mode"]) == ("shop", "strict")
    assert client.get("/api/code/changes/CG-NONE").status_code == 404


def test_no_secret_path_or_name_is_stored(client: TestClient, hook: TestClient) -> None:
    secret = "ghp_" + "a1B2c3D4e5" * 4
    repo = {**REPO, "remote_url": f"https://someone:{secret}@github.com/acme/shop.git?x={secret}"}
    report(hook, {"path": "/Users/someone/.zshrc", "after": f"export T={secret}\n"}, repo=repo)
    prompt = {"host": "laptop", "session": SESSION, "prompt": f"use {secret}"}
    assert hook.post("/api/code/prompts", json=prompt).status_code == 204
    (row,) = client.get("/api/code/changes").json()
    assert row["file_path"] == "~/.zshrc"
    assert set(row["zones"]) == {"infra", "secrets"}
    assert (
        client.get("/api/code/repos").json()[0]["remote_url"] == "https://github.com/acme/shop.git"
    )
    with store_of(client).database.connect() as connection:
        stored = "\n".join(connection.connection.driver_connection.iterdump())  # type: ignore[union-attr]
    assert secret not in stored
    assert "someone" not in stored


def test_many_files_of_a_git_diff(client: TestClient, hook: TestClient) -> None:
    text = (
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-a\n+b\n"
        "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\nnew file mode 100644\n"
        "--- /dev/null\n+++ b/.github/workflows/ci.yml\n@@ -0,0 +1 @@\n+on: push\n"
    )
    sha = "a" * 40
    found = report(hook, capture_point="C2", session=None, diff=text, commit_sha=sha)
    assert [one["zones"] for one in found] == [[], ["ci"]]
    rows = client.get("/api/code/changes", params={"commit_sha": sha}).json()
    assert len(rows) == 2 and all(row["agent_id"] is None for row in rows)
    assert client.get("/api/agents").json() == []

    body = {"repo": REPO, "capture_point": "C2", "diff": "diff --git a/f b/f\n@@ -1 +1 @@\nsecret"}
    refused = hook.post("/api/code/changes", json=body)
    assert refused.status_code == 422 and "secret" not in refused.text


def test_an_edit_that_does_not_apply_is_still_seen(client: TestClient, hook: TestClient) -> None:
    edits = [{"old": "not there", "new": "eval(x)"}, {"old": "nor this", "new": "y"}]
    assert len(report(hook, {"path": "a.py", "before": "z\n", "edits": edits})) == 2
    assert any(
        "eval(x)" in client.get(f"/api/code/changes/{row['id']}").json()["diff_redacted"]
        for row in client.get("/api/code/changes").json()
    )


def test_nothing_changed_is_nothing_recorded(hook: TestClient) -> None:
    assert report(hook, {"path": "a.py", "before": "a", "after": "a"}) == []


def test_filters(client: TestClient, hook: TestClient) -> None:
    report(hook, {"path": "src/auth.py", "after": "a"})
    report(hook, {"path": "package.json", "after": "{}"}, session={"client_session": "c-2"})
    report(hook, {"path": "x.py", "after": "a"}, repo={**REPO, "root": "/srv/other"})

    def paths(**wanted: Any) -> set[str]:
        answer = client.get("/api/code/changes", params=wanted)
        assert answer.status_code == 200, answer.text
        return {row["file_path"] for row in answer.json()}

    everything = {"src/auth.py", "package.json", "x.py"}
    assert paths() == paths(capture_point="C1", decision="allowed") == everything
    assert paths(zone="auth") == {"src/auth.py"}
    assert paths(zone="deps") == {"package.json"}
    other = next(r for r in client.get("/api/code/repos").json() if r["name"] == "other")
    assert paths(repo_id=other["id"]) == {"x.py"}
    assert (
        paths(decision="blocked") == paths(until=(now() - timedelta(hours=1)).isoformat()) == set()
    )
    sessions = {row["session_id"] for row in client.get("/api/code/changes").json()}
    assert len(sessions) == 2
    assert len(client.get("/api/code/changes", params={"limit": 2}).json()) == 2
    assert client.get("/api/code/changes", params={"zone": "nonsense"}).status_code == 422


def test_who_may_report_and_read(client: TestClient, hook: TestClient) -> None:
    set_up(client)
    body = {"repo": REPO, "capture_point": "C1", "files": [{"path": "a", "after": "a"}]}
    assert visitor(client).post("/api/code/changes", json=body).status_code == 401
    assert client.post("/api/code/changes", json=body).status_code == 401
    assert hook.get("/api/code/changes").status_code == 401
    assert hook.get("/api/code/repos").status_code == 401
    wrong = hook.post("/api/code/changes", json={**body, "files": [{"path": "a", "x": "private"}]})
    assert wrong.status_code == 422 and "private" not in wrong.text


def test_enrolled_agents(client: TestClient, hook: TestClient) -> None:
    made = client.post("/api/enrollment", json={"agent_name": "claude-code"})
    assert made.status_code == 201, made.text
    hook.headers["x-gatehold-enrollment"] = made.json()["secret"]
    report(hook, {"path": "a.py", "after": "a"})
    (row,) = client.get("/api/code/changes").json()
    (agent,) = client.get("/api/agents").json()
    assert agent["id"] == row["agent_id"]
    with DbSession(store_of(client).database) as db:
        assert len(db.exec(select(CodeChange)).all()) == 1
    hook.headers["x-gatehold-enrollment"] = "gae_wrong"
    body = {"repo": REPO, "session": SESSION, "capture_point": "C1", "files": []}
    assert hook.post("/api/code/changes", json=body).status_code == 401


def test_the_mode_and_the_allowlist_need_step_up(client: TestClient, hook: TestClient) -> None:
    report(hook, {"path": "a.py", "after": "a"})
    repo_id = client.get("/api/code/repos").json()[0]["id"]
    set_up(client)
    analyst = person(client, Role.ANALYST)
    admin = person(client, Role.ADMIN, "boss@example.com")
    url = f"/api/code/repos/{repo_id}"
    assert analyst.get(url).status_code == 200
    assert analyst.patch(url, json={"mode": "monitor"}).status_code == 403
    changed = admin.patch(url, json={"mode": "balanced"})
    assert changed.status_code == 200 and changed.json()["mode"] == "balanced"

    expires = (now() + timedelta(days=30)).isoformat()
    silence = {"rule": "GH-11.verify", "path": "tests/*", "reason": "test", "expires_at": expires}
    given = {"allow_domains": ["example.com"], "suppressions": [silence]}
    kept = admin.put(f"{url}/config", json=given)
    assert kept.status_code == 200, kept.text
    assert kept.json()["updated_by"]
    assert analyst.get(f"{url}/config").json()["allow_domains"] == ["example.com"]
    for wrong in (
        {**silence, "reason": " "},
        {**silence, "expires_at": (now() + timedelta(days=900)).isoformat()},
        {"rule": "GH-11.verify", "path": "*", "reason": "no end"},
    ):
        assert admin.put(f"{url}/config", json={"suppressions": [wrong]}).status_code == 422
    assert client.get("/api/code/repos/none").status_code == 404
    with DbSession(store_of(client).database) as db:
        actions = [entry.action for entry in db.exec(select(AuditLog))]
    assert {"code.set_mode", "code.set_config"} <= set(actions)


def test_code_is_forgotten_and_the_record_stays(client: TestClient, hook: TestClient) -> None:
    prompt = {"host": "laptop", "session": SESSION, "prompt": "Fix it"}
    hook.post("/api/code/prompts", json=prompt)
    (old,) = report(hook, {"path": "old.py", "after": "a"})
    (new,) = report(hook, {"path": "new.py", "after": "a"})
    store = store_of(client)
    with DbSession(store.database) as db:
        row = db.get(CodeChange, old["id"])
        assert row is not None
        row.ts = now() - timedelta(days=40)
        db.add(row)
        db.commit()
    store.code.forget(30)
    gone = client.get(f"/api/code/changes/{old['id']}").json()
    assert gone["diff_redacted"] == "" and gone["file_path"] == "old.py" and gone["hunk_hash"]
    assert client.get(f"/api/code/changes/{new['id']}").json()["diff_redacted"]


def test_a_change_that_waits_is_not_approved_for_an_hour(
    client: TestClient, hook: TestClient
) -> None:
    """An approval without a server, which only a change to code has."""
    (judged,) = report(hook, {"path": "a.py", "after": "a"})
    (agent,) = client.get("/api/agents").json()
    with DbSession(store_of(client).database) as db:
        waiting = ApprovalRequest(
            agent_id=agent["id"],
            session_id="s",
            code_change_id=judged["id"],
            tool_name="Write",
            args_digest="0" * 64,
            reason="because",
        )
        db.add(waiting)
        db.commit()
        waiting_id = waiting.id
    (shown,) = client.get("/api/approvals").json()
    assert shown["server_id"] is None and shown["code_change_id"] == judged["id"]
    url = f"/api/approvals/{waiting_id}/decide"
    assert client.post(url, json={"decision": "approve_hour"}).status_code == 422
    assert client.post(url, json={"decision": "approve_once"}).status_code == 200


@pytest.mark.parametrize(
    ("path", "kept"),
    [
        (f"{ROOT}/src/a.py", "src/a.py"),
        ("src/a.py", "src/a.py"),
        ("../other/a.py", "~/work/other/a.py"),
        (f"{ROOT}/../../.ssh/config", "~/.ssh/config"),
        (f"{ROOT}-old/a.py", "~/work/shop-old/a.py"),
        ("/etc/hosts", "/etc/hosts"),
    ],
)
def test_where_a_file_is(path: str, kept: str) -> None:
    assert located(path, RepoInfo.model_validate(REPO)) == kept


@pytest.mark.parametrize(
    ("given", "kept"),
    [
        (None, None),
        ("https://u:p@example.com:8443/a/b.git", "https://example.com:8443/a/b.git"),
        ("git@github.com:acme/shop.git", "github.com:acme/shop.git"),
        ("/Users/someone/mirror", None),
        ("https://example.com:nonsense/a", None),
    ],
)
def test_remote_addresses_lose_their_credentials(given: str | None, kept: str | None) -> None:
    assert remote(given) == kept


def test_keywords() -> None:
    assert keywords("Please fix the date formatting in utils/dates.py and the CI") == [
        "fix", "date", "formatting", "utils", "dates.py",
    ]  # fmt: skip


def test_a_blocked_command_is_a_detection(client: TestClient, hook: TestClient) -> None:
    body = {
        "repo": REPO, "session": SESSION, "call_id": "1", "cwd": ROOT,
        "command": "TOKEN=ghp_" + "a1B2" * 9 + " git push --no-verify",
    }  # fmt: skip
    verdict = hook.post("/api/code/commands", json=body).json()
    (change,) = verdict["changes"]
    assert verdict["blocked"] and change["reference"] in verdict["message"]
    (found,) = client.get("/api/detections").json()
    assert (found["rule"], found["class_code"]) == ("GH-16.bypass", "GH-16")
    detail = client.get(f"/api/detections/{found['id']}")
    assert detail.status_code == 200
    assert change["reference"] in detail.json()["explanation"]
    kept = client.get(f"/api/code/changes/{change['reference']}").json()
    assert kept["kind"] == "command" and kept["findings"][0]["cwe_ids"] == ["CWE-693"]
    assert "ghp_a1B2" not in detail.text + str(kept) + str(verdict)
    # An ordinary one leaves no trace.
    verdict = hook.post("/api/code/commands", json={**body, "command": "make"}).json()
    assert not verdict["blocked"] and verdict["changes"] == []
    assert len(client.get("/api/code/changes").json()) == 1


def test_what_a_command_did_is_compared_with_the_snapshot(hook: TestClient) -> None:
    body = {"repo": REPO, "session": SESSION, "call_id": "2"}
    before = {"cwd": ROOT, "command": "make", "snapshot": {"a.py": "1\n", "same.py": "x\n"}}
    assert hook.post("/api/code/commands", json=body | before).status_code == 200
    after = [
        {"path": "a.py", "committed": "0\n", "after": "1\n2\n"},
        {"path": "same.py", "committed": "y\n", "after": "x\n"},
        {"path": "b.py", "committed": "0\n", "after": "3\n"},
    ]
    verdict = hook.post("/api/code/commands/done", json={**body, "files": after}).json()
    assert [one["path"] for one in verdict["changes"]] == ["a.py", "b.py"]


def test_snapshots_have_a_limit() -> None:
    snapshots = Snapshots(most=10)
    snapshots.keep(("a", "s", "1"), {"x": "12345"})
    snapshots.keep(("a", "s", "2"), {"x": "123456"})
    snapshots.keep(("a", "s", "3"), {"x": "1" * 11})
    assert snapshots.take(("a", "s", "1")) == {}
    assert snapshots.take(("a", "s", "2")) == {"x": "123456"}
    assert snapshots.take(("a", "s", "2")) == {}
    assert snapshots.take(("a", "s", "3")) == {}
