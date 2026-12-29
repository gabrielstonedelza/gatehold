"""Semgrep, OSV-Scanner and Gitleaks (addendum 02, section 4.4), as other programs on the
developer's computer. All three are optional. What they say is brought into one form here, and only
about lines that changed.

They run on copies in a temporary directory, so that no file in a repository can tell them what to
overlook, and so that they read what is committed and not what is on disk by then. Output formats
were checked with Semgrep 1.190.0, OSV-Scanner 2.8.0 and Gitleaks 8.30.1 on 2026-12-20.

Used by ``gatehold-hook`` too, so it only imports the standard library and small parts of Gatehold.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any

from gatehold.codeguard.diff import FileDiff

type Json = dict[str, Any]

SEMGREP, OSV, GITLEAKS = "semgrep", "osv-scanner", "gitleaks"
ENGINES = (SEMGREP, OSV, GITLEAKS)
RULES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "semgrep.yaml")
MAX_PACKAGES = 1_000
MAX_FOUND = 500
"""Findings per engine and scan."""
_ELSEWHERE = ("~/.local/bin", "/opt/homebrew/bin", "/usr/local/bin", "~/go/bin")
"""Where they are usually put. Programs with windows start git with a short PATH."""
_SEMGREP_FILES = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
_LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
    "poetry.lock", "uv.lock", "pipfile.lock", "pdm.lock", "pylock.toml", "go.mod", "cargo.lock",
    "gemfile.lock", "composer.lock", "pom.xml", "gradle.lockfile", "packages.lock.json",
    "mix.lock", "pubspec.lock",
}  # fmt: skip
_REQUIREMENTS = re.compile(r"requirements[\w.-]*\.txt")


class EngineError(Exception):
    """It did not do its work. The text says why, for people."""


@dataclass
class Source:
    """A changed file."""

    path: str
    text: str = ""
    """The whole file as it is now. Not needed for Gitleaks."""
    before: str | None = None
    added: dict[int, str] = field(default_factory=dict)
    """The new lines by their numbers."""

    @classmethod
    def of(cls, file: FileDiff, text: str = "", before: str | None = None) -> "Source":
        added = {line.new: line.text for line in file.added if line.new is not None}
        return cls(file.path, text, before, added)

    @property
    def name(self) -> str:
        return os.path.basename(self.path) or "file"


def locate(engine: str, root: str | None = None) -> str | None:
    """Never one that is in the repository itself."""
    found = shutil.which(engine)
    if found is None or not os.path.isabs(found):
        places = os.pathsep.join(os.path.expanduser(place) for place in _ELSEWHERE)
        found = shutil.which(engine, path=places)
    if found and root and os.path.realpath(found).startswith(os.path.realpath(root) + os.sep):
        return None
    return found


_VERSION = re.compile(r"\d+\.\d+[\w.+-]*")


def version(program: str) -> str | None:
    """Semgrep takes a second to say it, so ask rarely."""
    flag = "version" if os.path.basename(program) == GITLEAKS else "--version"
    try:
        done = _run([program, flag], cwd=tempfile.gettempdir(), timeout=30)
    except EngineError:
        return None
    found = _VERSION.search(done.stdout)
    return found[0][:40] if found else None


def _run(command: list[str], *, cwd: str, timeout: float) -> subprocess.CompletedProcess[str]:
    env = {
        name: value
        for name, value in os.environ.items()
        # Settings that could make them overlook something, or send results somewhere.
        if not name.startswith(("SEMGREP_", "GITLEAKS_", "OSV_"))
    }
    env |= {
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_SETTINGS_FILE": os.path.join(cwd, ".semgrep-settings.yml"),
        "SEMGREP_LOG_FILE": os.devnull,
    }
    try:
        return subprocess.run(  # noqa: S603
            command,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise EngineError(f"it took more than {timeout:.0f} seconds") from None
    except OSError as error:
        raise EngineError(f"it could not be started ({type(error).__name__})") from None


@contextmanager
def _copies(texts: list[tuple[str, str]]) -> Iterator[tuple[str, list[str]]]:
    """A directory that only this person can read, with each text under its file name."""
    with tempfile.TemporaryDirectory(prefix="gatehold-", ignore_cleanup_errors=True) as directory:
        directory = os.path.realpath(directory)
        places = []
        for number, (name, text) in enumerate(texts):
            os.mkdir(os.path.join(directory, str(number)))
            place = os.path.join(directory, str(number), name)
            with open(place, "w", encoding="utf-8", errors="replace", newline="") as file:
                file.write(text)
            places.append(place)
        yield directory, places


def _read(text: str, done: subprocess.CompletedProcess[str]) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        # Not what it wrote, which can quote code.
        raise EngineError(f"it stopped with exit code {done.returncode}") from None


# --- Gitleaks


def leaks(program: str, sources: list[Source], *, allow_comments: bool) -> list[Json]:
    """Credentials in the lines that were added. Their values stay where they are.
    ``allow_comments`` is for people: an agent could write ``gitleaks:allow`` itself."""
    sources = [source for source in sources if source.added]
    if not sources:
        return []
    numbers = [list(source.added) for source in sources]
    texts = [(source.name, "\n".join(source.added.values()) + "\n") for source in sources]
    command = [program, "dir", ".", "--report-format", "json", "--report-path", "-", "--redact"]
    command += ["--no-banner", "--no-color", "--log-level", "error", "--exit-code", "0"]
    if not allow_comments:
        command.append("--ignore-gitleaks-allow")
    with _copies(texts) as (directory, _):
        done = _run(command, cwd=directory, timeout=30)
        found = _read(done.stdout, done)
    return read_gitleaks(found, [source.path for source in sources], numbers)


def read_gitleaks(found: Any, paths: list[str], numbers: list[list[int]]) -> list[Json]:
    results = []
    for one in found or []:
        index = _index(str(one["File"]))
        if index is None or index >= len(paths):
            continue
        # It counts from 1 in this version, and from 0 in some older ones.
        at = min(max(int(one["StartLine"]), 1), len(numbers[index])) - 1
        end = min(max(int(one["EndLine"]), 1), len(numbers[index])) - 1
        results.append(
            {
                "engine": GITLEAKS,
                "rule": str(one["RuleID"])[:200],
                "path": paths[index],
                "line_start": numbers[index][at],
                "line_end": numbers[index][max(at, end)],
            }
        )
    return results[:MAX_FOUND]


def _index(path: str) -> int | None:
    """Which of the copies."""
    parts = path.replace("\\", "/").split("/")
    return int(parts[-2]) if len(parts) >= 2 and parts[-2].isdecimal() else None


# --- Semgrep


def reads_code(path: str) -> bool:
    return os.path.splitext(path)[1].lower() in _SEMGREP_FILES


def code(program: str, sources: list[Source], configs: list[str]) -> tuple[list[Json], str | None]:
    """Also returns what went wrong in part, if anything did."""
    sources = [source for source in sources if source.added and reads_code(source.path)]
    if not sources:
        return [], None
    command = [program, "scan", "--json", "--metrics=off", "--disable-version-check"]
    command += ["--quiet", "--no-git-ignore", "--disable-nosem", "--jobs=2", "--timeout=10"]
    command += [f"--config={config}" for config in configs]
    with _copies([(source.name, source.text) for source in sources]) as (directory, places):
        done = _run([*command, *places], cwd=directory, timeout=240)
        found = _read(done.stdout, done)
    if done.returncode not in (0, 1) and not found.get("results"):
        raise EngineError(f"it stopped with exit code {done.returncode}")
    scanned = len(found.get("paths", {}).get("scanned", places))
    problem = None
    if scanned < len(places):
        problem = f"it did not read {len(places) - scanned} of {len(places)} files"
    return read_semgrep(found, sources), problem


def read_semgrep(found: Json, sources: list[Source]) -> list[Json]:
    results = []
    for one in found.get("results", []):
        index = _index(str(one["path"]))
        if index is None or index >= len(sources):
            continue
        source = sources[index]
        start, end = int(one["start"]["line"]), int(one["end"]["line"])
        changed = [number for number in range(start, end + 1) if number in source.added]
        if not changed:
            continue
        extra = one["extra"]
        about = extra.get("metadata") or {}
        cwe = about.get("cwe") or []
        results.append(
            {
                "engine": SEMGREP,
                # It puts the path of the configuration in front.
                "rule": str(one["check_id"]).rpartition(".")[2][:200],
                "path": source.path,
                "line_start": start,
                "line_end": end,
                "message": " ".join(str(extra.get("message", "")).split())[:1_000],
                "severity": _SEVERITY.get(str(extra.get("severity", "")).upper(), "medium"),
                "confidence": str(about.get("confidence", "medium")).lower(),
                "cwe": _cwe(cwe if isinstance(cwe, list) else [cwe]),
            }
        )
    return results[:MAX_FOUND]


_SEVERITY = {
    "CRITICAL": "high", "HIGH": "high", "ERROR": "high", "MEDIUM": "medium", "WARNING": "medium",
    "LOW": "low", "INFO": "low", "INVENTORY": "low", "EXPERIMENT": "low",
}  # fmt: skip


def _cwe(given: list[Any]) -> list[str]:
    """``CWE-89: Improper ...`` in the rules of others."""
    return [found[0] for one in given if (found := re.match(r"CWE-\d{1,5}", str(one)))][:10]


# --- OSV-Scanner


def is_lockfile(path: str) -> bool:
    name = os.path.basename(path).lower()
    return name in _LOCKFILES or bool(_REQUIREMENTS.fullmatch(name))


type Package = tuple[str, str, str]
"""Ecosystem, name and version."""


def vulnerable(program: str, sources: list[Source], private: list[str]) -> list[Json]:
    """Packages with known problems, that were not there before. In two steps, so that osv.dev only
    hears of those that are new, and never of private ones."""
    sources = [source for source in sources if source.added and is_lockfile(source.path)]
    if not sources:
        return []
    texts = [(source.name, source.text) for source in sources]
    texts += [(source.name, source.before) for source in sources if source.before is not None]
    with _copies(texts) as (directory, places):
        command = [program, "scan", "source", "--format", "json", "--verbosity", "error"]
        command += ["--no-resolve", "--no-call-analysis=all", f"--config={os.devnull}"]
        for place in places:
            kind = "requirements.txt:" if _REQUIREMENTS.fullmatch(os.path.basename(place)) else ""
            command += ["--lockfile", f"{kind}{place}"]
        # This wants a database that is not there, and says so after listing the packages.
        done = _run([*command, "--offline", "--all-packages"], cwd=directory, timeout=60)
        lists = read_packages(_read(done.stdout, done), len(places))
        before = set().union(*lists[len(sources) :])
        new = [packages - before for packages in lists[: len(sources)]]
        wanted = sorted(
            one
            for one in set().union(*new)
            if one[2] and not any(fnmatchcase(one[1].lower(), p.lower()) for p in private)
        )
        if not wanted:
            return []
        if len(wanted) > MAX_PACKAGES:
            raise EngineError(f"{len(wanted)} new packages at once are too many to look up")
        asked = os.path.join(directory, "osv-scanner.json")
        with open(asked, "w", encoding="utf-8") as file:
            listed = [
                {"package": {"ecosystem": kind, "name": name, "version": number}}
                for kind, name, number in wanted
            ]
            json.dump({"results": [{"packages": listed}]}, file)
        done = _run(
            [
                program, "scan", "source", "--format", "json", "--verbosity", "error",
                "--no-resolve", f"--config={os.devnull}", "--lockfile", f"osv-scanner:{asked}",
            ],
            cwd=directory,
            timeout=90,
        )  # fmt: skip
    if done.returncode not in (0, 1):
        raise EngineError("osv.dev could not be reached, or did not answer")
    return read_osv(_read(done.stdout, done), sources, new)


def read_packages(found: Json, count: int) -> list[set[Package]]:
    """For each file, what is in it."""
    lists: list[set[Package]] = [set() for _ in range(count)]
    for result in found.get("results") or []:
        index = _index(str(result["source"]["path"]))
        if index is not None and index < count:
            lists[index] |= {_package(one["package"]) for one in result["packages"]}
    return lists


def _package(given: Json) -> Package:
    return (str(given.get("ecosystem", "")), str(given["name"]), str(given.get("version", "")))


def read_osv(found: Json, sources: list[Source], new: list[set[Package]]) -> list[Json]:
    results = []
    for result in found.get("results") or []:
        for one in result["packages"]:
            package = _package(one["package"])
            ids = [str(v["id"]) for v in one.get("vulnerabilities") or []]
            if not ids:
                continue
            malicious = [found for found in ids if found.startswith("MAL-")]
            worst = max((_score(group) for group in one.get("groups") or []), default=0.0)
            for source, packages in zip(sources, new, strict=True):
                if package not in packages:
                    continue
                line = _line(source, package)
                results.append(
                    {
                        "engine": OSV,
                        "rule": "malicious" if malicious else "vulnerable",
                        "path": source.path,
                        "line_start": line,
                        "line_end": line,
                        "severity": "high" if worst >= 7 else "low" if 0 < worst < 4 else "medium",
                        "package": package[1][:300],
                        "version": package[2][:100],
                        "ids": (malicious or ids)[:20],
                    }
                )
    return results[:MAX_FOUND]


def _score(group: Json) -> float:
    try:
        return float(group.get("max_severity") or 0)
    except ValueError:
        return 0.0


def _line(source: Source, package: Package) -> int | None:
    """Where it is in the file, as well as that can be told without knowing every format."""
    _, name, number = package
    named = re.compile(rf"(?<![\w@/.-]){re.escape(name)}(?![\w-])", re.IGNORECASE)
    also = re.compile(rf"node_modules/{re.escape(name)}\"", re.IGNORECASE)
    lines = [n for n, text in source.added.items() if named.search(text) or also.search(text)]
    exact = [n for n in lines if number in source.added[n]]
    return next(iter(exact or lines), None)
