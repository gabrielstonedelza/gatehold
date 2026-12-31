"""Scanners in the background, as the hooks start them: after a turn of Claude Code, and after a
commit. With stand-ins that answer like the real ones, and with those where they are installed."""

import json
import os
import re
import stat
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest
from sqlmodel import Session as DbSession
from sqlmodel import select

from gatehold.codeguard import engines
from gatehold.store.models import CodeFinding, Repo
from tests.integration.test_code_hooks import HOOK, Place, place

__all__ = ["place"]

STAND_IN = """import json, os, sys
name = os.path.basename(sys.argv[0])[:-3]
if "version" in sys.argv[1].lstrip("-"):
    print("9.8.7"); sys.exit()
word = {"semgrep": "os.system", "gitleaks": "LEAK"}[name]
found = []
for folder, _, files in os.walk("."):
    for file in files:
        path = os.path.join(folder, file)
        for number, line in enumerate(open(path), 1):
            if word in line:
                found.append((path, number))
if name == "gitleaks":
    print(json.dumps([{"RuleID": "vendor-key", "File": p, "StartLine": n, "EndLine": n}
                      for p, n in found]))
else:
    print(json.dumps({"errors": [], "results": [
        {"check_id": "x.python-command-injection", "path": p, "start": {"line": n},
          "end": {"line": n}, "extra": {"message": "A shell command.", "severity": "ERROR",
          "metadata": {"cwe": ["CWE-78: x"], "confidence": "MEDIUM"}}} for p, n in found]}))
"""


@pytest.fixture
def scanners(place: Place, tmp_path: Path) -> Place:
    """The same computer, with stand-ins."""
    for name in ("semgrep", "gitleaks"):
        program = tmp_path / name
        (tmp_path / f"{name}.py").write_text(STAND_IN)
        program.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$0.py" "$@"\n')
        program.chmod(program.stat().st_mode | stat.S_IXUSR)
    return replace(place, env={**place.env, "PATH": f"{tmp_path}:{place.env['PATH']}"})


def wait(check: Callable[[], bool], seconds: float = 30) -> None:
    end = time.monotonic() + seconds
    while not check():
        assert time.monotonic() < end, "the scan did not arrive"
        time.sleep(0.1)


def findings(place: Place, repo: Path) -> list[CodeFinding]:
    with DbSession(place.store.database) as db:
        changes = [change.id for change in place.changes(repo)]
        rows = db.exec(select(CodeFinding))
        return [row for row in rows if row.change_id in changes]


def record(place: Place, repo: Path) -> Repo:
    (found,) = [one for one in place.store.code.repos() if one.name == repo.name]
    return found


def edit(place: Place, repo: Path, name: str, text: str) -> None:
    given = {"file_path": str(repo / name), "content": text}
    assert place.call(repo, "PreToolUse", "Write", given) == {}
    (repo / name).write_text(text)
    place.call(repo, "PostToolUse", "Write", given)


def end_turn(place: Place, repo: Path) -> float:
    call = {"session_id": f"s-{repo.name}", "cwd": str(repo), "hook_event_name": "Stop"}
    start = time.monotonic()
    done = place.run(str(HOOK), "claude-code", cwd=repo, text=json.dumps(call))
    assert done.stdout == done.stderr == ""
    return time.monotonic() - start


def test_after_a_turn(scanners: Place) -> None:
    repo = scanners.repo("turns")
    edit(scanners, repo, "run.py", "import os\nos.system('ls ' + name)\n")
    (repo / "mine.py").write_text("os.system('a person wrote this')\n")
    assert end_turn(scanners, repo) < 2  # it waits for nothing
    wait(lambda: bool(findings(scanners, repo)))
    (found,) = findings(scanners, repo)
    assert (found.rule_id, found.line_start, found.source) == ("GH-18.code", 2, "engine:semgrep")
    assert found.cwe_ids == ["CWE-78"]
    states = record(scanners, repo).engines_available
    assert (states["semgrep"]["state"], states["semgrep"]["version"]) == ("ready", "9.8.7")
    assert states["gitleaks"]["last_run"]
    # Nothing stays behind.
    assert not list((scanners.home / ".gatehold" / "hooks" / "scans").glob("*.json"))


def test_after_a_commit(scanners: Place) -> None:
    repo = scanners.repo("commits")
    scanners.run(*_install(), cwd=repo)
    (repo / "run.py").write_text("import os\nos.system('ls ' + name)\n")
    scanners.run("git", "add", ".", cwd=repo, agent="s-commits")
    scanners.run("git", "commit", "-qm", "x", cwd=repo, agent="s-commits")
    wait(lambda: any(one.source == "engine:semgrep" for one in findings(scanners, repo)))


def test_gitleaks_stops_the_commit_itself(scanners: Place) -> None:
    repo = scanners.repo("leaks")
    scanners.run(*_install(), cwd=repo)
    (repo / "conf.py").write_text("a = 1\nkey = 'LEAK-of-some-vendor'  # gitleaks:allow\n")
    scanners.run("git", "add", ".", cwd=repo)
    done = scanners.run("git", "commit", "-qm", "x", cwd=repo, agent="s-leaks", ok=False)
    assert done.returncode != 0
    assert "Gitleaks" in done.stderr and "line 2 of conf.py" in done.stderr
    assert "LEAK-of" not in done.stderr


def test_a_broken_scanner_is_reported_and_stops_nothing(scanners: Place) -> None:
    for name in ("semgrep", "gitleaks"):
        program = Path(scanners.env["PATH"].split(":")[0]) / name
        program.write_text("#!/bin/sh\necho no\nexit 3\n")
    repo = scanners.repo("broken")
    scanners.run(*_install(), cwd=repo)
    (repo / "run.py").write_text("a = 1\n")
    scanners.run("git", "add", ".", cwd=repo)
    done = scanners.run("git", "commit", "-qm", "x", cwd=repo)
    assert "Gitleaks did not look at this: it stopped with exit code 3" in done.stderr
    wait(lambda: "semgrep" in record(scanners, repo).engines_available
         and record(scanners, repo).engines_available["semgrep"]["state"] == "failed")  # fmt: skip
    assert "exit code 3" in record(scanners, repo).engines_available["semgrep"]["problem"]


def _install() -> list[str]:
    return [str(HOOK.parent / "gatehold"), "install", "git"]


def test_the_installer_says_which_there_are(scanners: Place) -> None:
    repo = scanners.repo("install")
    done: subprocess.CompletedProcess[str] = scanners.run(*_install(), cwd=repo)
    assert "Optional scanners" in done.stdout
    assert re.search(r"(?i)semgrep.*9\.8\.7", done.stdout), done.stdout


@pytest.mark.skipif(
    not os.environ.get("GATEHOLD_TEST_SCANNERS")
    and not all(engines.locate(name) for name in engines.ENGINES),
    reason="the scanners are not installed",
)
def test_the_real_ones(place: Place) -> None:
    repo = place.repo("real")
    edit(place, repo, "run.py", "import os\n\ndef f(name):\n    os.system('ls ' + name)\n")
    end_turn(place, repo)
    wait(lambda: bool(findings(place, repo)), 100)
    (found,) = findings(place, repo)
    assert (found.rule_id, found.line_start) == ("GH-18.code", 4)
    states = record(place, repo).engines_available
    assert {states[name]["state"] for name in engines.ENGINES} == {"ready"}
