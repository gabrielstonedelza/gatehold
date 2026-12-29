"""Runs the scanners in the background (addendum 02, section 4.4), after an agent's turn and after
a commit. ``gatehold-hook`` starts it, and waits for nothing: this takes seconds.

One scan at a time, for all repositories together, and with low priority. Results go to the server,
which puts them next to the change that they are about.
"""

import contextlib
import hashlib
import json
import os
import sys
import time
from collections.abc import Iterator
from typing import Any

from gatehold.codeguard import diff, engines
from gatehold.codeguard.engines import ENGINES, OSV, SEMGREP, EngineError, Source
from gatehold.codeguard.hook import (
    _DIFF,
    Repository,
    UnreachableError,
    _commit_diff,
    _committed,
    _differing,
    _is_text,
    _load,
    _post,
    _read,
    _save,
    _state,
)
from gatehold.codeguard.zones import is_about_code, normalize

MAX_FILES = 300
MAX_TEXT = 1_000_000
"""Characters of a file. Larger ones are data, or made by a tool."""
KEPT = 200
"""Repositories whose last scan is remembered."""
OLDEST = 3_600
"""Seconds. Work that was left behind, as when the computer was switched off."""

type Json = dict[str, Any]


def _queue() -> str:
    return _state("scans")


def later(root: str, session: Json | None, commit: str | None) -> None:
    """Leaves work to do, and starts a process for it."""
    import subprocess

    name = f"{time.time_ns()}-{os.getpid()}.json"
    _save(
        os.path.join(_queue(), name),
        {"root": root, "session": session, "commit": commit, "at": time.time()},
    )
    subprocess.Popen(
        # Not from the repository, where a directory could be named like a module.
        [sys.executable, "-P", "-m", "gatehold.codeguard.deep"],
        cwd=os.path.dirname(_queue()),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


@contextlib.contextmanager
def _alone(name: str, *, wait: bool) -> Iterator[bool]:
    try:
        import fcntl
    except ImportError:  # Windows
        yield True
        return
    os.makedirs(_queue(), mode=0o700, exist_ok=True)
    with open(os.path.join(_queue(), name), "w") as file:
        try:
            fcntl.flock(file, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except OSError:
            yield False
            return
        yield True


def _jobs() -> list[Json]:
    """Takes what there is to do. Of several turns in a repository, only the last counts."""
    found: dict[str, Json] = {}
    with contextlib.suppress(OSError):
        for entry in sorted(os.scandir(_queue()), key=lambda entry: entry.name):
            if not entry.name.endswith(".json"):
                continue
            job = _load(entry.path)
            os.unlink(entry.path)
            if job.get("root") and float(job.get("at", 0)) > time.time() - OLDEST:
                key = json.dumps([job["root"], job.get("session"), job.get("commit")])
                found.pop(key, None)
                found[key] = job
    return list(found.values())


def main() -> int:
    with contextlib.suppress(OSError, AttributeError):
        os.nice(10)
    with contextlib.ExitStack() as held:
        # One works, one waits for it, and what comes after leaves its work to those.
        with _alone("waiting", wait=False) as first:
            if not first:
                return 0
            held.enter_context(_alone("working", wait=True))
        while jobs := _jobs():
            for job in jobs:
                with contextlib.suppress(UnreachableError):
                    scan(Repository(str(job["root"])), job.get("session"), job.get("commit"))
    return 0


# --- What there is to look at


def _known(text: str | None) -> str | None:
    return text if text is not None and len(text) <= MAX_TEXT and _is_text(text) else None


def of_commit(repository: Repository, commit: str) -> list[Source]:
    changed = _commit_diff(repository, commit)
    if not changed:
        return []
    files = [file for file in diff.parse(changed.decode("utf-8", "replace")) if file.added]
    files = files[:MAX_FILES]
    now = _committed(repository, commit, [file.path for file in files])
    locks = [file.old_path or file.path for file in files if engines.is_lockfile(file.path)]
    then = _committed(repository, f"{commit}^", locks) if locks else {}
    return [
        Source.of(file, text, then.get(file.old_path or file.path))
        for file in files
        if (text := _known(now.get(file.path))) is not None
    ]


def of_working_tree(repository: Repository) -> list[Source]:
    """What differs from the last commit."""
    changed = repository.run("diff", "HEAD", *_DIFF, timeout=30.0)
    files = diff.parse(changed.decode("utf-8", "replace")) if changed else []
    tracked = {file.path for file in files}
    sources = []
    for file in files[:MAX_FILES]:
        text = _known(_read(os.path.join(repository.root, file.path)))
        if file.added and text is not None:
            sources.append(Source.of(file, text))
    locks = [source.path for source in sources if engines.is_lockfile(source.path)]
    then = _committed(repository, "HEAD", locks) if locks else {}
    for source in sources:
        source.before = then.get(source.path)
    for name in (_differing(repository, None) or [])[:MAX_FILES]:
        path = os.path.join(repository.root, name)
        if name in tracked or os.path.islink(path):
            continue
        if (text := _known(_read(path))) is not None:
            lines = [line.removesuffix("\n") for line in diff.split(text)]
            sources.append(Source(name, text, None, dict(enumerate(lines, start=1))))
    return sources


# --- The scan


def installed(root: str | None = None) -> dict[str, Json]:
    """Where each is, and its version. Missing ones are missing here."""
    kept = _load(_state("engines.json"))
    found: dict[str, Json] = {}
    for name in ENGINES:
        program = engines.locate(name, root)
        if program is None:
            continue
        try:
            stamp = os.stat(program).st_mtime
        except OSError:
            continue
        known = kept.get(name, {})
        if known.get("program") != program or known.get("stamp") != stamp:
            known = {"program": program, "stamp": stamp, "version": engines.version(program)}
        found[name] = known
    if found != kept:
        _save(_state("engines.json"), found)
    return found


def _own_rules() -> str | None:
    """Semgrep rules that the person put there."""
    directory = os.path.join(os.path.dirname(os.path.dirname(_queue())), "semgrep")
    return directory if os.path.isdir(directory) and os.listdir(directory) else None


def _semgrep(program: str, sources: list[Source]) -> tuple[list[Json], str | None]:
    sources = [one for one in sources if is_about_code(normalize(one.path))]
    own = _own_rules()
    if own is None:
        return engines.code(program, sources, [engines.RULES_FILE])
    try:
        return engines.code(program, sources, [engines.RULES_FILE, own])
    except EngineError:
        found, _ = engines.code(program, sources, [engines.RULES_FILE])
        return found, f"it could not use the rules in {own}, so it ran without them"


def scan(repository: Repository, session: Json | None, commit: str | None) -> None:
    sources = of_commit(repository, commit) if commit else of_working_tree(repository)
    digest = ""
    seen = _load(_state("scanned.json"))
    if not commit:
        content = json.dumps([[one.path, one.added] for one in sources])
        digest = hashlib.sha256(content.encode("utf-8", "replace")).hexdigest()
        if not sources or seen.get(repository.root) == digest:
            return
    there = installed(repository.root)
    state: dict[str, Json] = {
        name: {"state": "ready", "version": there[name]["version"]}
        if name in there
        else {"state": "missing"}
        for name in ENGINES
    }
    body: Json = {"repo": repository.info(), "engines": state}
    allowed = _post("scans/start", body, timeout=20.0)
    findings: list[Json] = []

    def run(name: str) -> None:
        program = there[name]["program"]
        problem = None
        if name == SEMGREP:
            found, problem = _semgrep(program, sources)
        elif name == OSV:
            found = engines.vulnerable(program, sources, list(allowed.get("private_packages", [])))
        elif commit:
            return  # looked at before the commit
        else:
            found = engines.leaks(program, sources, allow_comments=session is None)
        findings.extend(found)
        state[name] |= {"ran": True, **({"problem": problem} if problem else {})}

    for name in there:
        if name == OSV and not allowed.get("package_checks"):
            state[name]["state"] = "off"
            continue
        try:
            run(name)
        except (EngineError, KeyError, TypeError, ValueError) as error:
            why = str(error) if isinstance(error, EngineError) else "its answer makes no sense"
            state[name] |= {"state": "failed", "problem": why}
    body |= {"session": session, "commit_sha": commit, "findings": findings}
    _post("scans", body, timeout=20.0)
    if digest:
        seen.pop(repository.root, None)
        _save(_state("scanned.json"), {**dict(list(seen.items())[-KEPT:]), repository.root: digest})


if __name__ == "__main__":
    sys.exit(main())
