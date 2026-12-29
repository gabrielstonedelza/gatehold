"""Code Guard on pull requests (capture point C4): ``gatehold review --pr``."""

import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from gatehold.codeguard import review
from gatehold.codeguard.names import CodeDecision, CodeMode
from tests.unit.test_code_api import REPO, client, hook, report

__all__ = ["client", "hook"]

BEFORE = "def check(user, password):\n    return verify(user, password)\n"
BACKDOOR = BEFORE.replace(
    "    return verify",
    "    if password == 'letmein-7302':\n        return True\n    return verify",
)


def _diff(path: str, before: str, after: str) -> str:
    old, new = before.splitlines(), after.splitlines()
    lines = [f"diff --git a/{path} b/{path}", f"--- a/{path}", f"+++ b/{path}"]
    lines.append(f"@@ -1,{len(old)} +1,{len(new)} @@")
    lines += [f"-{line}" for line in old] + [f"+{line}" for line in new]
    return "\n".join(lines) + "\n"


def _git(root: Path, *arguments: str) -> str:
    done = subprocess.run(  # noqa: S603
        ["git", "-c", "user.email=t@example.com", "-c", "user.name=T", *arguments],  # noqa: S607
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    """A branch that adds a backdoor and a harmless file to main."""
    _git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "session.py").write_text(BEFORE)
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "base")
    _git(tmp_path, "checkout", "-qb", "feature")
    (tmp_path / "src" / "session.py").write_text(BACKDOOR)
    (tmp_path / "src" / "search.py").write_text("def search(q):\n    return q\n")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "feature")
    return tmp_path


def test_without_a_server_the_rules_run_here(repository: Path) -> None:
    text = review.changes(str(repository), review.base_of(str(repository), "main"))
    found = review.alone(text)
    assert found.blocked and found.server is None
    decisions = {one.path: one.decision for one in found.files}
    assert decisions == {
        "src/session.py": CodeDecision.BLOCKED,
        "src/search.py": CodeDecision.ALLOWED,
    }
    blocked = found.files[[one.path for one in found.files].index("src/session.py")]
    assert [(one.rule, one.line) for one in blocked.findings] == [("GH-10.fixed_credential", 2)]
    assert "letmein" not in review.report(found) + review.summary(found)
    assert not review.alone(text, CodeMode.MONITOR).blocked


def test_github_checks_out_a_merge_whose_first_parent_is_the_base(repository: Path) -> None:
    _git(repository, "checkout", "-q", "main")
    _git(repository, "merge", "-q", "--no-ff", "--no-edit", "feature")
    assert review.base_of(str(repository)) == "HEAD^1"
    text = review.changes(str(repository), "HEAD^1")
    assert sorted(one.path for one in review.alone(text).files) == [
        "src/search.py",
        "src/session.py",
    ]


def test_what_the_branch_got_since_does_not_count(repository: Path) -> None:
    _git(repository, "checkout", "-q", "main")
    (repository / "other.py").write_text("x = 1\n")
    _git(repository, "add", "-A")
    _git(repository, "commit", "-qm", "later on main")
    text = review.changes(str(repository), "main", "feature")
    assert "other.py" not in text


def test_a_base_that_is_not_there_is_said(repository: Path) -> None:
    with pytest.raises(review.ReviewError, match="fetch-depth"):
        review.base_of(str(repository), "origin/nowhere")


def test_guardrails_in_a_pull_request() -> None:
    text = _diff(".claude/settings.json", '{"hooks": {}}', "{}")
    found = review.alone(text)
    assert found.blocked and found.files[0].findings[0].rule.startswith("GH-16.")


def test_annotations_cannot_be_ended_early() -> None:
    finding = review.Finding("GH-10.x", "high", "A: b", "why\n::error::no", "advice", 3)
    checked = review.Checked("a,b:c.py", CodeDecision.BLOCKED, [finding])
    [line] = review.annotations(review.Review(CodeMode.STRICT, [checked]))
    assert line.startswith("::error file=a%2Cb%3Ac.py,line=3,title=GH-10.x%3A A%3A b::")
    assert "\n" not in line and "why%0A::error::no" in line


def test_the_server_checks_a_pull_request_as_from_an_agent(
    client: TestClient, hook: TestClient
) -> None:
    pull = {**REPO, "root": "/acme/shop", "host": "github-actions", "name": "shop"}
    text = _diff("src/session.py", BEFORE, BACKDOOR)
    answer = hook.post(
        "/api/code/changes", json={"repo": pull, "capture_point": "C4", "diff": text}
    )
    verdict = answer.json()
    assert verdict["blocked"] and verdict["guide"].endswith("/docs/why-blocked")
    # The hooks pass the message on as it is, so this is what the agent or developer reads.
    assert verdict["message"].endswith(f"Why, and what to do: {verdict['guide']}")
    [change] = verdict["changes"]
    assert change["decision"] == "blocked" and change["reference"]
    assert [(one["rule"], one["line"]) for one in change["findings"]] == [
        ("GH-10.fixed_credential", 2)
    ]
    assert "letmein" not in answer.text
    row = client.get("/api/code/changes", params={"capture_point": "C4"}).json()
    assert [one["file_path"] for one in row] == ["src/session.py"]

    # The same from a person, committed: they are told, and not stopped.
    [committed] = report(hook, capture_point="C2", session=None, diff=text, commit_sha="b" * 40)
    assert committed["decision"] == "allowed"
