"""What an agent read with its own tools, for policies that hold a send after a read.

``gatehold-hook`` adds it to the notes of the window, which the wrappers of MCP servers keep
(``gatehold.policy.window``). It also keeps the notes of each session: a session can go on in
another window, and still has in it what it read before. Only imports small parts of the standard
library, because the hook runs around everything that an agent does.
"""

import hashlib
import hmac
import json
import os
import re
import time
from collections.abc import Iterator
from typing import Any

from gatehold.policy.processes import append, file_name, find_window, one_process

SERVER = "claude-code"
"""What policies call the agent's own tools, where they name a server."""
KEPT_DAYS = 90
"""Notes of a session that nobody went on with."""
_TRANSCRIPT_START = 400_000

type Json = dict[str, Any]


def _lines(path: str) -> list[bytes]:
    """Without the last one if it is cut off, which says that somebody was at it."""
    try:
        with open(path, "rb") as file:
            return file.read().splitlines()
    except FileNotFoundError:
        return []


def _is_note(line: bytes) -> bool:
    return b'"ts"' in line


def _origin(transcript: str) -> str | None:
    """The first message of a session. One that was forked begins with the same."""
    try:
        with open(transcript, "rb") as file:
            start = file.read(_TRANSCRIPT_START)
    except OSError:
        return None
    for line in start.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and entry.get("type") == "user" and entry.get("uuid"):
            return str(entry["uuid"])
    return None


class Notes:
    """Of one session, in the window where it is now."""

    def __init__(self, folder: str, session: str, transcript: str = "", key: str = "") -> None:
        self.folder = folder
        self._key = key.encode()
        self._transcript = transcript
        digest = hashlib.sha256(session.encode("utf-8", "replace")).hexdigest()
        self._sessions = os.path.join(folder, "sessions")
        self._path = os.path.join(self._sessions, f"{digest[:32]}.jsonl")
        self._window: str | None = None
        self.lost = False
        self.id = digest[:16]

    def _find(self) -> str | None:
        """The file of this window. None if it is not known: then only the session counts."""
        try:
            process = find_window(one_process, os.getppid())
        except (OSError, ValueError, IndexError):
            return None
        return os.path.join(self.folder, file_name(process)) if process else None

    def _say(self, line: Json) -> None:
        append(self._path, json.dumps(line, separators=(",", ":")).encode() + b"\n")

    def arrive(self, *, fresh: bool = False) -> None:
        """Brings the notes of the session and of its window together. ``fresh`` says that the
        session begins now, with nothing in it. Raises ``OSError`` if they cannot be kept."""
        os.makedirs(self._sessions, mode=0o700, exist_ok=True)
        self._window = self._find()
        own = _lines(self._path)
        marks = [json.loads(line) for line in own if not _is_note(line)]
        begun = next((mark for mark in reversed(marks) if "window" in mark), None)
        name = os.path.basename(self._window) if self._window else ""
        if fresh or begun is None or begun["window"] != name:
            # What the window read before a fresh session does not come along to another window.
            begun = {"window": name, "since": time.time() if fresh or begun else 0}
            self._say(begun)
            if self._window:
                for line in filter(_is_note, own):
                    append(self._window, line + b"\n")
        elif self._window and any(map(_is_note, own)):
            there = set(_lines(self._window))
            if any(line not in there for line in own if _is_note(line)):
                self._say({"lost": True})
                self.lost = True
        self.lost = self.lost or any("lost" in mark for mark in marks)
        if not any("origin" in mark for mark in marks) and (origin := _origin(self._transcript)):
            self._inherit(origin, set(own))
        if self._window:
            known = set(_lines(self._path))
            for line in _lines(self._window):
                if _is_note(line) and line not in known and self._ts(line) >= begun["since"]:
                    append(self._path, line + b"\n")

    @staticmethod
    def _ts(line: bytes) -> float:
        return float(json.loads(line)["ts"])

    def _inherit(self, origin: str, own: set[bytes]) -> None:
        """What the session read that this one was forked from. It has another name."""
        mark = json.dumps({"origin": origin}, separators=(",", ":")).encode()
        for entry in os.scandir(self._sessions):
            if entry.path == self._path or not entry.name.endswith(".jsonl"):
                continue
            theirs = _lines(entry.path)
            if mark not in theirs:
                continue
            for line in theirs:
                if (_is_note(line) or b'"lost"' in line) and line not in own:
                    self._add(line)
                    self.lost = self.lost or b'"lost"' in line
        append(self._path, mark + b"\n")

    def _add(self, line: bytes) -> None:
        # First where others look. Whoever compares the two then never misses one there.
        if self._window and _is_note(line):
            append(self._window, line + b"\n")
        append(self._path, line + b"\n")

    def write(self, tool: str, given: Any, tags: list[str], *, partial: bool) -> None:
        text = json.dumps([tool, given], sort_keys=True, ensure_ascii=False, default=str)
        # Keyed, so that a short secret in a command cannot be found by trying.
        of = hmac.new(self._key, text.encode("utf-8", "replace"), hashlib.sha256).hexdigest()
        note = {
            "ts": round(time.time(), 3),
            "server_id": SERVER,
            "server": SERVER,
            "tool": tool[:200],
            "tags": sorted(tags),
            "of": of[:16],
            "event": None,
            "partial": partial,
        }
        self._add(json.dumps(note, separators=(",", ":")).encode())

    def all(self) -> list[Json]:
        """What the agent read, each thing once."""
        found: dict[tuple[Any, ...], Json] = {}
        for path in (self._path, self._window):
            for line in _lines(path) if path else []:
                if _is_note(line):
                    note = json.loads(line)
                    key = (note["server_id"], note["tool"], *note["tags"], note["of"])
                    if key not in found or found[key]["ts"] < note["ts"]:
                        found[key] = note
        return sorted(found.values(), key=lambda note: float(note["ts"]))

    def tidy(self) -> None:
        for entry in os.scandir(self._sessions):
            if entry.stat().st_mtime < time.time() - KEPT_DAYS * 86_400:
                os.unlink(entry.path)


_MENTION = re.compile(r"(?:^|\s)@(?:\"([^\"\n]+)\"|(\S+))")


def mentioned(prompt: str) -> Iterator[str]:
    """Files that a person put into a prompt with ``@``. The agent gets them without a tool."""
    for match in _MENTION.finditer(prompt):
        yield re.sub(r"(?:#L\d+(?:-\d+)?)?[.,;:!?)]*$", "", match[1] or match[2])
