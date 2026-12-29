"""A whole folder of code: what ``gatehold scan`` checks.

For code that is there already, such as a project from somebody else. The rules run here, on this
computer. They only read the files: nothing in the folder is run, not even git, whose settings in
the folder could start programs. A server only gets what was found, and never the code.
"""

import os
import stat
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from gatehold.codeguard import content, diff
from gatehold.codeguard.content.change import is_for_show
from gatehold.codeguard.content.code import SECRET, TEST_SECRET
from gatehold.codeguard.rules import Action, Found
from gatehold.proxy.redact import Redactor

MAX_FILE = 2_000_000
"""Bytes. Larger files are named, and not read."""
MAX_FILES = 50_000
MAX_SENT = 500
"""Findings that a server gets, the worst first."""
MAX_NAMED = 50
"""Of the files and folders that were not read."""

_FOLDERS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "site-packages", "__pycache__",
    ".tox", ".nox", ".next", ".nuxt", ".gradle", ".terraform", ".mypy_cache", ".ruff_cache",
    ".pytest_cache",
}  # fmt: skip
"""Made by tools, or by others. Installed packages alone can be a hundred times the project."""
_ONLY_CHANGES = {
    "GH-11.silenced", "GH-12.new_address", "GH-15.owners", "GH-15.unpinned_action",
    "GH-15.workflow_secret",
}  # fmt: skip
"""These say that something is new, and in a whole project everything is."""


class ProjectError(Exception):
    """Said as it is, to the person."""


@dataclass(frozen=True)
class Finding:
    path: str
    found: Found

    @property
    def serious(self) -> bool:
        """What is hardly ever right. The rest is worth a look."""
        return self.found.rule.action is Action.BLOCK


@dataclass
class Scan:
    root: str
    files: int = 0
    findings: list[Finding] = field(default_factory=list)
    """The worst first."""
    folders: list[str] = field(default_factory=list)
    """That were left out."""
    unread: list[str] = field(default_factory=list)
    """Files that should have been read, and could not be."""
    binary: int = 0
    """Pictures, programs and such, which these rules cannot read."""

    @property
    def serious(self) -> list[Finding]:
        return [one for one in self.findings if one.serious]


# --- Reading


def _files(root: str, scan: Scan, *, everything: bool) -> Iterator[tuple[str, str]]:
    def failed(error: OSError) -> None:
        scan.unread.append(os.path.relpath(str(error.filename), root))

    for directory, folders, names in os.walk(root, onerror=failed):
        kept = []
        for name in sorted(folders):
            path = os.path.join(directory, name)
            if os.path.islink(path):
                continue  # what it leads to is elsewhere, or is read anyway
            # A virtual environment can have any name.
            made = name in _FOLDERS or os.path.exists(os.path.join(path, "pyvenv.cfg"))
            # Further checkouts of the same repository, made for agents.
            made = made or (name == "worktrees" and os.path.basename(directory) == ".claude")
            if name == ".git" or (made and not everything):
                if name not in (".git", "__pycache__"):
                    scan.folders.append(os.path.relpath(path, root))
                continue
            kept.append(name)
        folders[:] = kept
        for name in sorted(names):
            path = os.path.join(directory, name)
            yield path, os.path.relpath(path, root).replace(os.sep, "/")


def _is_code(name: str) -> bool:
    return bool(content.Change(name, diff.FileDiff(name, "added")).language)


def _text(raw: bytes, name: str) -> str | None:
    """None if it is not text."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        raw = raw.decode("utf-16", "replace").encode("utf-8", "replace")
    if b"\0" in raw:
        # No reason to look away from what is run as code.
        if not _is_code(name):
            return None
        raw = raw.replace(b"\0", b"")
    return raw.decode("utf-8", "replace")


def _read(path: str) -> bytes | None:
    """None if it is too large. Never waits, as reading a pipe would."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as file:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            return b""
        raw = file.read(MAX_FILE + 1)
    return raw if len(raw) <= MAX_FILE else None


def _credentials(path: str, text: str) -> Iterator[Found]:
    # Those are for credentials, and git is usually told to leave them out.
    name = path.rpartition("/")[2]
    if name == ".env" or name.startswith(".env."):
        return
    redactor = Redactor()
    redactor.text(text)
    if not redactor.credentials:
        return
    rule = TEST_SECRET if is_for_show(path) else SECRET
    left = set(redactor.credentials)
    for number, line in enumerate(text.split("\n"), start=1):
        alone = Redactor()
        alone.text(line)
        if alone.credentials:
            what = ", ".join(sorted(alone.credentials)).replace("_", " ")
            why = f"line {number} has what looks like a credential ({what})"
            yield Found(rule, why, path, number)
            left -= alone.credentials
    if left:
        what = ", ".join(sorted(left)).replace("_", " ")
        yield Found(rule, f"it has what looks like a credential ({what})", path)


def check_file(path: str, text: str) -> list[Found]:
    """Every line of it, as if all of it were new."""
    change = content.Change(path, diff.compute(path, None, text), None, text)
    found = [one for one in content.check(change) if one.rule.id not in _ONLY_CHANGES]
    return found + list(_credentials(path, text))[: content.MOST]


def scan(
    root: str, *, everything: bool = False, progress: Callable[[int], None] = lambda _: None
) -> Scan:
    """``everything`` also reads installed packages and what tools made."""
    root = os.path.realpath(root)
    if not os.path.isdir(root):
        raise ProjectError(f"{root} is not a folder")
    result = Scan(root)
    for path, name in _files(root, result, everything=everything):
        if os.path.islink(path):
            continue
        try:
            raw = _read(path)
        except OSError:
            result.unread.append(name)
            continue
        # A picture may be large. Code should not be.
        if raw is None and _is_code(name):
            result.unread.append(name)
            continue
        text = _text(raw, name) if raw is not None else None
        if text is None:
            result.binary += 1
            continue
        if result.files >= MAX_FILES:
            raise ProjectError(
                f"it has more than {MAX_FILES:,} files. Check the folders in it one by one"
            )
        result.files += 1
        result.findings += [Finding(name, one) for one in check_file(name, text)]
        progress(result.files)
    result.findings.sort(key=lambda one: (-one.found.rule.action, one.path, one.found.line or 0))
    return result


# --- For a server


def body(scan: Scan) -> dict[str, Any]:
    """No code: what was found where. The server knows the rules by their ids."""
    from gatehold.codeguard.hook import Repository

    repo = Repository(scan.root).info()
    if repo["root"] != scan.root:
        # A part of a repository is a project of its own here.
        repo = {"root": scan.root, "host": repo["host"], "home": repo["home"]}
    return {
        "repo": repo,
        "files": scan.files,
        "binary": scan.binary,
        "folders": [name[:4_096] for name in scan.folders[:MAX_NAMED]],
        "unread": [name[:4_096] for name in scan.unread[:MAX_NAMED]],
        "unread_count": len(scan.unread),
        "serious": len(scan.serious),
        "other": len(scan.findings) - len(scan.serious),
        "findings": [
            {
                "path": one.path[:4_096],
                "rule": one.found.rule.id,
                "line": one.found.line,
                "why": one.found.why[:1_000],
            }
            for one in scan.findings[:MAX_SENT]
        ],
    }


# --- Said


def _plain(text: str) -> str:
    """File names come from the project, and could otherwise give orders to the terminal."""
    return "".join(c if c.isprintable() else "\N{REPLACEMENT CHARACTER}" for c in text)


def _count(number: int, one: str, more: str) -> str:
    return f"{number:,} {one if number == 1 else more}"


def report(scan: Scan) -> str:
    out = [f"Gatehold checked {_count(scan.files, 'file', 'files')} in {_plain(scan.root)}."]
    others = [one for one in scan.findings if not one.serious]
    for title, group in (("Looks dangerous", scan.serious), ("Worth a look", others)):
        if not group:
            continue
        out.append(f"\n{title}: {len(group)}")
        for path in Counter(one.path for one in group):
            out.append(f"\n  {_plain(path)}")
            for one in group:
                if one.path == path:
                    rule = one.found.rule
                    out.append(f"    {rule.title}: {_plain(one.found.why)} ({rule.id})")
    if not scan.findings:
        out.append("\nNothing suspicious was found.")
    if scan.folders:
        names = ", ".join(map(_plain, scan.folders[:5]))
        more = f" and {len(scan.folders) - 5} more" if len(scan.folders) > 5 else ""
        out.append(f"\nLeft out: {names}{more}. To check these too, add --all.")
    if scan.unread:
        names = ", ".join(map(_plain, scan.unread[:5]))
        more = f" and {len(scan.unread) - 5} more" if len(scan.unread) > 5 else ""
        out.append(f"\nCould not be read, or too large: {names}{more}. Look at these yourself.")
    if scan.binary:
        files = _count(scan.binary, "file that is", "files that are")
        out.append(f"\nNot checked: {files} not text, such as pictures and programs.")
    out.append(
        "\nThis finds what bad code usually looks like. It can miss some, and what it finds can be "
        "harmless."
    )
    return "\n".join(out)
