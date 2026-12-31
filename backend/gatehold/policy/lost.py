"""Notes of which something is missing. Until an administrator looked at them, everything that their
window sends counts as if it had read something sensitive."""

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel

from gatehold.policy import notefile


class LostNotes(BaseModel):
    id: str
    """The name of the window, or of a session whose window is gone."""
    agent: str | None = None
    changed_at: datetime
    reads: int
    """Notes that are still there."""


def _groups(folder: Path) -> Iterator[tuple[str, list[Path]]]:
    """A window with the sessions that it had last: they belong together."""
    sessions: dict[str, list[Path]] = {}
    for path in sorted((folder / "sessions").glob("*.jsonl")):
        name = ""
        for line in _lines(path):
            name = str(line.get("window") or name)
        sessions.setdefault(name, []).append(path)
    for path in sorted(folder.glob("*.jsonl")):
        yield path.stem, [path, *sessions.pop(path.name, [])]
    for paths in sessions.values():
        for path in paths:
            yield path.stem, [path]


def _lines(path: Path) -> list[notefile.Json]:
    try:
        return notefile.read(path.read_bytes(), b"").lines
    except OSError:
        return []


def _is_lost(path: Path, key: bytes) -> bool:
    try:
        content = path.read_bytes()
    except OSError:
        return True
    return notefile.read(content, key).lost or (not content.endswith(b"\n") and bool(content))


def lost_notes(folder: Path, key: bytes) -> list[LostNotes]:
    found = []
    for name, paths in _groups(folder):
        if not any(_is_lost(path, key) for path in paths):
            continue
        lines = [line for path in paths for line in _lines(path)]
        found.append(
            LostNotes(
                id=name,
                agent=next((str(one["kind"]) for one in lines if one.get("kind")), None),
                changed_at=datetime.fromtimestamp(max(p.stat().st_mtime for p in paths), UTC),
                reads=len({json.dumps(one) for one in lines if "ts" in one}),
            )
        )
    return sorted(found, key=lambda one: one.changed_at, reverse=True)


def clear_notes(folder: Path, key: bytes, name: str) -> bool:
    """What is there counts, and what is missing no longer does. Whether there was such a window."""
    for found, paths in _groups(folder):
        if found == name:
            return all([notefile.clear(path, key) for path in paths])
    return False
