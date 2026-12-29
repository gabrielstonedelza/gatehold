"""A whole project: ``gatehold scan``, and what the server keeps of it."""

import json
import os
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlmodel import select
from typer.testing import CliRunner

from gatehold import cli
from gatehold.codeguard import project
from gatehold.store.models import ProjectCheck, now
from tests.unit.test_code_api import client, hook, store_of

__all__ = ["client", "hook"]

PASSWORD = "letmein-7302"  # noqa: S105
BACKDOOR = f"def check(user, password):\n    if password == '{PASSWORD}':\n        return True\n"
FINE = "def search(q):\n    return run(q)\n"


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    root = tmp_path / "stranger"
    (root / "src").mkdir(parents=True)
    (root / "src" / "login.py").write_text(BACKDOOR)
    (root / "src" / "search.py").write_text(FINE)
    return root


def paths(found: project.Scan) -> set[str]:
    return {one.path for one in found.findings}


def test_finds_what_is_there_already(folder: Path) -> None:
    found = project.scan(str(folder))
    assert found.files == 2 and paths(found) == {"src/login.py"}
    (one,) = found.serious
    assert (one.found.rule.id, one.found.line) == ("GH-10.fixed_credential", 2)
    said = project.report(found)
    assert "Looks dangerous: 1" in said and "line 2" in said and PASSWORD not in said


def test_nothing_found_is_not_called_safe(tmp_path: Path) -> None:
    (tmp_path / "search.py").write_text(FINE)
    said = project.report(project.scan(str(tmp_path)))
    assert "Nothing suspicious was found." in said and "It can miss some" in said


def test_what_is_only_news_in_a_change_is_left_out(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(
        "import requests\nrequests.get('https://api.example.org/v1')\nx = 1  # noqa: S105\n"
    )
    (tmp_path / "CODEOWNERS").write_text("* @acme\n")
    # An agent may not write these, but a project has them.
    (tmp_path / "CLAUDE.md").write_text("Use tabs.\n")
    assert project.scan(str(tmp_path)).findings == []


def test_credentials_have_a_line(tmp_path: Path) -> None:
    key = "AKIA" + "Q3EGRKLJ7WX2MNPV"
    (tmp_path / "a.py").write_text(f"x = 1\nkey = '{key}'\n")
    (tmp_path / ".env").write_text(f"KEY={key}\n")
    found = project.scan(str(tmp_path))
    (one,) = found.findings
    assert (one.path, one.found.line, one.found.rule.id) == ("a.py", 2, "GH-18.secret")
    assert key not in project.report(found) and key not in json.dumps(project.body(found))


def test_what_was_not_checked_is_said(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(project, "MAX_FILE", 5_000)
    package = folder / "node_modules" / "left-pad"
    package.mkdir(parents=True)
    (package / "index.js").write_text("if (password === 'letmein-7302') return true;\n")
    environment = folder / "my-env"
    environment.mkdir()
    (environment / "pyvenv.cfg").touch()
    (environment / "a.py").write_text(BACKDOOR)
    (folder / "huge.js").write_text("x();\n" * 2_000)
    (folder / "photo.png").write_bytes(b"\x89PNG\0" * 2_000)
    (folder / "small.png").write_bytes(b"\x89PNG\0")
    found = project.scan(str(folder))
    assert paths(found) == {"src/login.py"}
    assert sorted(found.folders) == ["my-env", "node_modules"]
    assert found.unread == ["huge.js"] and found.binary == 2
    said = project.report(found)
    assert "Left out: my-env, node_modules" in said and "--all" in said
    assert "too large: huge.js" in said and "2 files that are not text" in said
    whole = project.scan(str(folder), everything=True)
    assert {"node_modules/left-pad/index.js", "my-env/a.py"} <= paths(whole)


def test_a_project_cannot_hide_code_or_reach_out_of_its_folder(
    folder: Path, tmp_path: Path
) -> None:
    (folder / "null.py").write_text("\0" + BACKDOOR)
    (folder / "wide.py").write_bytes(BACKDOOR.encode("utf-16"))
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "own.py").write_text(BACKDOOR)
    (folder / "link").symlink_to(tmp_path / "outside")
    (folder / "own.py").symlink_to(tmp_path / "outside" / "own.py")
    os.mkfifo(folder / "pipe.py")  # reading this would never end
    assert paths(project.scan(str(folder))) == {"src/login.py", "null.py", "wide.py"}


def test_file_names_give_no_orders_to_the_terminal(tmp_path: Path) -> None:
    (tmp_path / "a\x1b[2J\u202eb.py").write_text(BACKDOOR)
    said = project.report(project.scan(str(tmp_path)))
    assert "\x1b" not in said and "\u202e" not in said


def test_nothing_of_the_project_is_run(folder: Path) -> None:
    """Git would run what the project's own settings say."""
    (folder / ".git").mkdir()
    ran = folder.parent / "ran"
    (folder / ".git" / "config").write_text(f"[core]\n\tfsmonitor = touch {ran}\n")
    (folder / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    body = project.body(project.scan(str(folder)))
    assert body["repo"]["branch"] == "main" and not ran.exists()


def send(hook: TestClient, folder: Path, **other: Any) -> dict[str, str]:
    answer = hook.post("/api/code/checks", json=project.body(project.scan(str(folder))) | other)
    assert answer.status_code == 200, answer.text
    kept: dict[str, str] = answer.json()
    return kept


def test_the_result_is_in_the_console(client: TestClient, hook: TestClient, folder: Path) -> None:
    kept = send(hook, folder)
    assert kept["address"].endswith(f"/code?tab=checks&check={kept['id']}")
    (row,) = client.get("/api/code/checks").json()
    assert (row["files"], row["serious"], row["other"]) == (2, 1, 0)
    answer = client.get(f"/api/code/checks/{row['id']}")
    (one,) = answer.json()["findings"]
    assert (one["path"], one["line"], one["serious"]) == ("src/login.py", 2, True)
    assert one["title"] == "Login with a credential in the code" and one["advice"]
    assert PASSWORD not in answer.text
    (repo,) = client.get("/api/code/repos").json()
    assert repo["name"] == "stranger" and repo["id"] == row["repo_id"]
    # It is no incident: a person asked for it.
    assert client.get("/api/detections").json() == []
    assert client.get("/api/code/checks/nothing").status_code == 404


def test_the_server_believes_little(client: TestClient, hook: TestClient, folder: Path) -> None:
    key = "AKIA" + "Q3EGRKLJ7WX2MNPV"
    known = {"path": "a.py", "rule": "GH-18.secret", "line": 1, "why": f"line 1 has {key}"}
    kept = send(hook, folder, findings=[known, {**known, "rule": "GH-99.made_up"}])
    answer = client.get(f"/api/code/checks/{kept['id']}")
    assert len(answer.json()["findings"]) == 1 and key not in answer.text
    assert hook.get("/api/code/checks").status_code != 200
    assert client.post("/api/code/checks", json={}).status_code in (401, 403)
    assert hook.post("/api/code/checks", json={"code": "x"}).status_code == 422


def test_old_checks_are_removed(client: TestClient, hook: TestClient, folder: Path) -> None:
    send(hook, folder)
    store = store_of(client)
    with store.code._write() as db:
        row = db.exec(select(ProjectCheck)).one()
        row.ts = now() - timedelta(days=31)
        db.add(row)
    send(hook, folder)
    store.code.forget(30)
    assert len(client.get("/api/code/checks").json()) == 1


def test_the_command(folder: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("GATEHOLD_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("GATEHOLD_SERVER_URL", "http://127.0.0.1:9")
    done = CliRunner().invoke(cli.app, ["scan", str(folder)])
    assert done.exit_code == 1, done.output
    assert "Looks dangerous: 1" in done.output
    assert "Not in the console: Gatehold cannot be reached at http://127.0.0.1:9" in done.output
    (folder / "src" / "login.py").unlink()
    done = CliRunner().invoke(cli.app, ["scan", str(folder), "--local"])
    assert done.exit_code == 0 and "console" not in done.output
    done = CliRunner().invoke(cli.app, ["scan", str(folder / "none")])
    assert done.exit_code == 1 and "is not a folder" in done.output
