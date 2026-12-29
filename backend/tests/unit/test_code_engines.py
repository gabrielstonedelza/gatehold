"""Semgrep, OSV-Scanner and Gitleaks: their real output, recorded on 2026-12-20, in Gatehold's form.
The last part runs the real programs, where they are installed."""

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest

from gatehold.codeguard import engines
from gatehold.codeguard.engines import EngineError, Source
from gatehold.codeguard.names import FindingSource
from gatehold.codeguard.report import EngineFinding
from gatehold.codeguard.rules import Action
from gatehold.codeguard.scanners import normalized

CORPUS = Path(__file__).parents[1] / "corpus" / "code"


def source(path: str, text: str, before: str | None = None, *added: int) -> Source:
    lines = dict(enumerate(text.split("\n"), start=1))
    return Source(path, text, before, {n: lines[n] for n in added or lines})


APP = source(
    "src/app.py",
    'import os\n\n\ndef clean(name):\n    os.system("rm " + name)\n    os.system("ls " + name)\n',
    None,
    5,
)
PAGE = source("web/a.ts", 'document.write("<b>" + name);\n')


@pytest.fixture
def recorded(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """Answers with what the real programs wrote. The calls are collected."""
    calls: list[list[str]] = []
    second = ["osv_packages.json", "osv.json"]

    def run(command: list[str], *, cwd: str, timeout: float) -> Any:
        calls.append(command)
        name = second.pop(0) if "osv" in command[0] else f"{Path(command[0]).name}.json"
        text = (CORPUS / "engines" / name).read_text()
        return subprocess.CompletedProcess(command, 0, text, "")

    monkeypatch.setattr(engines, "_run", run)
    return calls


def test_semgrep(recorded: list[list[str]]) -> None:
    found, problem = engines.code("/bin/semgrep", [APP, PAGE], ["rules.yaml"])
    assert problem is None
    # The same mistake one line further down was there before.
    first, second = (EngineFinding.model_validate(one) for one in found)
    assert (first.rule, first.path, first.line_start) == (
        "python-command-injection", "src/app.py", 5,
    )  # fmt: skip
    assert (second.rule, second.path, second.severity) == (
        "script-unescaped-html", "web/a.ts", "medium",
    )  # fmt: skip
    one = normalized(first, first.path)
    assert (one.rule.id, one.rule.severity, one.rule.cwe) == ("GH-18.code", "high", ("CWE-78",))
    assert one.rule.action is Action.ALERT
    assert one.why.startswith("line 5 of src/app.py: A shell command")
    assert one.source is FindingSource.SEMGREP
    # Nothing about the code is sent anywhere, and a comment in the code changes nothing.
    assert {"--metrics=off", "--disable-nosem", "--disable-version-check"} <= set(recorded[0])


def test_gitleaks(recorded: list[list[str]]) -> None:
    sources = [source("a.txt", "x"), Source("src/conf.py", added={7: "A = 1", 30: "T = 'x'"})]
    (found,) = engines.leaks("/bin/gitleaks", sources, allow_comments=False)
    # Counted in the file, and not in the copy that it read.
    assert (found["path"], found["line_start"]) == ("src/conf.py", 30)
    one = normalized(EngineFinding.model_validate(found), "src/conf.py")
    assert (one.rule.id, one.rule.action) == ("GH-18.secret", Action.BLOCK)
    assert one.source is FindingSource.GITLEAKS
    one = normalized(EngineFinding.model_validate(found), "tests/test_conf.py")
    assert (one.rule.id, one.rule.action) == ("GH-18.test_secret", Action.ALERT)
    assert "--redact" in recorded[0] and "--ignore-gitleaks-allow" in recorded[0]


def test_osv_scanner(recorded: list[list[str]]) -> None:
    lock = source("package-lock.json", '"node_modules/lodash": {\n"version": "4.17.15"\n', "{}")
    pinned = source("api/requirements.txt", "flask==0.12\nrequests==2.32.3\n")
    found = engines.vulnerable("/bin/osv-scanner", [lock, pinned], ["left-*"])
    by_name = {one["package"]: one for one in found}
    # minimist was there before, and left-pad is private.
    assert set(by_name) == {"flask", "requests", "lodash", "flatmap-stream"}
    assert (by_name["lodash"]["path"], by_name["lodash"]["line_start"]) == ("package-lock.json", 1)
    assert by_name["requests"]["line_start"] == 2
    one = normalized(EngineFinding.model_validate(by_name["flatmap-stream"]), "package-lock.json")
    assert (one.rule.id, one.rule.action) == ("GH-13.malicious", Action.BLOCK)
    one = normalized(EngineFinding.model_validate(by_name["lodash"]), "package-lock.json")
    assert (one.rule.id, one.rule.severity) == ("GH-18.vulnerable_package", "high")
    assert one.rule.action is Action.ALERT
    assert "GHSA-29mw-wpgm-hmr9" in one.why and "and 2 more" in one.why
    listed, asked = recorded
    assert "--offline" in listed
    assert "--offline" not in asked and asked[-1].startswith("osv-scanner:")


def test_only_new_packages_that_are_not_private_are_asked_about(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked: list[str] = []

    def run(command: list[str], *, cwd: str, timeout: float) -> Any:
        if command[-1].startswith("osv-scanner:"):
            text = Path(command[-1].removeprefix("osv-scanner:")).read_text()
            asked.extend(
                one["package"]["name"] for one in json.loads(text)["results"][0]["packages"]
            )
            return subprocess.CompletedProcess(command, 0, '{"results": []}', "")
        text = (CORPUS / "engines" / "osv_packages.json").read_text()
        return subprocess.CompletedProcess(command, 127, text, "")

    monkeypatch.setattr(engines, "_run", run)
    files = [source("package-lock.json", "x", "y"), source("requirements.txt", "x")]
    assert engines.vulnerable("osv-scanner", files, ["left-*", "FLASK"]) == []
    assert sorted(asked) == ["flatmap-stream", "lodash", "requests"]


def test_what_goes_wrong_is_said(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(command: list[str], *, cwd: str, timeout: float) -> Any:
        return subprocess.CompletedProcess(command, 2, "", "secret = 'hunter2'")

    monkeypatch.setattr(engines, "_run", broken)
    with pytest.raises(EngineError, match=r"^it stopped with exit code 2$"):
        engines.code("semgrep", [APP], [])
    with pytest.raises(EngineError, match="exit code 2"):
        engines.leaks("gitleaks", [APP], allow_comments=False)
    monkeypatch.undo()
    with pytest.raises(EngineError, match="could not be started"):
        engines.leaks("/nowhere/gitleaks", [APP], allow_comments=False)


def test_a_scanner_in_the_repository_is_not_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    program = tmp_path / "bin" / "gitleaks"
    program.parent.mkdir()
    program.write_text("#!/bin/sh\n")
    program.chmod(0o755)
    monkeypatch.setenv("PATH", str(program.parent))
    assert engines.locate("gitleaks") == str(program)
    assert engines.locate("gitleaks", str(tmp_path)) is None


def test_settings_that_could_hide_something_are_not_passed_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITLEAKS_CONFIG", "/tmp/mine.toml")  # noqa: S108
    monkeypatch.setenv("SEMGREP_APP_TOKEN", "x")
    done = engines._run(["/usr/bin/env"], cwd=str(tmp_path), timeout=5)
    assert "GITLEAKS_CONFIG" not in done.stdout and "SEMGREP_APP_TOKEN" not in done.stdout
    assert "SEMGREP_SEND_METRICS=off" in done.stdout


# --- With the real programs. CI has them.


def real(name: str) -> str:
    found = engines.locate(name)
    if found is None:
        if os.environ.get("GATEHOLD_TEST_SCANNERS"):
            pytest.fail(f"{name} is not installed")
        pytest.skip(f"{name} is not installed")
    return found


@pytest.mark.parametrize("name", ["examples.py", "examples.ts"])
def test_our_semgrep_rules(name: str) -> None:
    """Each finds its examples of bad code, and nothing in those of good code."""
    text = (CORPUS / "semgrep" / f"{name}.txt").read_text()
    found, problem = engines.code(real("semgrep"), [source(name, text)], [engines.RULES_FILE])
    lines = text.split("\n")
    wanted = {
        (given[1], number + 1)
        for number, line in enumerate(lines, start=1)
        if (given := re.search(r"bad: ([\w-]+)", line))
    }
    assert problem is None
    assert {(one["rule"], one["line_start"]) for one in found} == wanted


def test_every_semgrep_rule_has_an_example() -> None:
    rules = set(re.findall(r"- id: ([\w-]+)", Path(engines.RULES_FILE).read_text()))
    examples = "".join(path.read_text() for path in (CORPUS / "semgrep").iterdir())
    assert rules == set(re.findall(r"bad: ([\w-]+)", examples))


def test_the_real_gitleaks() -> None:
    secret = "ghp_" + "a1B2c3D4e5" * 4
    text = f"a = 1\nT = '{secret}'  # gitleaks:allow\n"
    program = real("gitleaks")
    (found,) = engines.leaks(program, [source("src/x.py", text)], allow_comments=False)
    assert (found["rule"], found["line_start"]) == ("github-pat", 2)
    assert engines.leaks(program, [source("src/x.py", text)], allow_comments=True) == []
