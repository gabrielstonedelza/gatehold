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
from collections.abc import Collection, Iterator
from typing import Any, NamedTuple

from gatehold.policy import notefile
from gatehold.policy.notefile import CHANGED, MISSING, append, is_note
from gatehold.policy.processes import Process, file_name, is_helper, locate, one_process

SERVER = "claude-code"
"""What policies call the agent's own tools, where they name a server."""
KEPT_DAYS = 90
"""Notes of a session that nobody went on with."""
_TRANSCRIPT_START = 400_000

type Json = dict[str, Any]


def _content(path: str) -> bytes:
    try:
        with open(path, "rb") as file:
            return file.read()
    except FileNotFoundError:
        return b""


def _line(what: Json) -> bytes:
    return json.dumps(what, separators=(",", ":")).encode() + b"\n"


def _said(content: bytes) -> list[bytes]:
    """The notes, as they stand there."""
    return [line for line in content.splitlines(keepends=True) if is_note(line)]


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

    def __init__(
        self,
        folder: str,
        session: str,
        transcript: str = "",
        key: str = "",
        known: Collection[str] = (),
    ) -> None:
        self.folder = folder
        self._key = key.encode()
        self._known = known
        self._transcript = transcript
        digest = hashlib.sha256(session.encode("utf-8", "replace")).hexdigest()
        self._sessions = os.path.join(folder, "sessions")
        self._path = os.path.join(self._sessions, f"{digest[:32]}.jsonl")
        self._window: str | None = None
        self.lost = False
        self.unknown = False
        """Whether nobody can tell which window this is."""
        self.id = digest[:16]

    def _find(self) -> str | None:
        """The file of this window. None if it is not known: then only the session counts."""
        pid = os.getppid()
        try:
            process = locate(one_process, pid, self._known).window
            # Only Claude Code starts this, whatever its program is called here.
            for _ in range(20):
                if process is not None or (found := one_process(pid)) is None or pid <= 1:
                    break
                if not is_helper(found):
                    process = Process(pid, found.started)
                pid = found.parent
        except (OSError, ValueError, IndexError):
            return None
        return os.path.join(self.folder, file_name(process)) if process else None

    def _say(self, line: Json) -> None:
        append(self._path, _line(line))

    def _loses(self, what: bytes = CHANGED) -> None:
        """Everybody has to know, also the wrappers."""
        self.lost = True
        append(self._path, what)
        if self._window:
            append(self._window, what)

    def arrive(self, *, fresh: bool = False) -> None:
        """Brings the notes of the session and of its window together. ``fresh`` says that the
        session begins now, with nothing in it. Raises ``OSError`` if they cannot be kept."""
        os.makedirs(self._sessions, mode=0o700, exist_ok=True)
        self._window = self._find()
        self.unknown = self._window is None
        content = _content(self._path)
        found = notefile.read(content, self._key)
        own, marks = _said(content), [line for line in found.lines if "ts" not in line]
        cut = bool(content) and not content.endswith(b"\n")
        begun = next((mark for mark in reversed(marks) if "window" in mark), None)
        name = os.path.basename(self._window) if self._window else ""
        if fresh or begun is None or begun["window"] != name:
            # What the window read before a fresh session does not come along to another window.
            begun = {"window": name, "since": time.time() if fresh or begun else 0}
            self._say(begun)
            if self._window and (own or found.lost):
                append(self._window, b"".join(own) + (MISSING if found.lost else b""))
        elif self._window and own:
            there = set(_said(_content(self._window)))
            if gone := [line for line in own if line not in there]:
                self._loses()
                append(self._window, b"".join(gone))  # once is enough
        self.lost = self.lost or found.lost or cut
        if not any("origin" in mark for mark in marks) and (origin := _origin(self._transcript)):
            self._inherit(origin, set(own))
        if self._window:
            whole = _content(self._window)
            self.lost = self.lost or notefile.read(whole, self._key).lost
            known = set(_said(_content(self._path)))
            new = [
                line
                for line in _said(whole)
                if line not in known and self._ts(line) >= begun["since"]
            ]
            if new:
                append(self._path, b"".join(new))

    @staticmethod
    def _ts(line: bytes) -> float:
        return float(json.loads(line)["ts"])

    def _inherit(self, origin: str, own: set[bytes]) -> None:
        """What the session read that this one was forked from. It has another name."""
        for entry in os.scandir(self._sessions):
            if entry.path == self._path or not entry.name.endswith(".jsonl"):
                continue
            content = _content(entry.path)
            theirs = notefile.read(content, self._key)
            if not any(line.get("origin") == origin for line in theirs.lines):
                continue
            new = [line for line in _said(content) if line not in own]
            if new:
                self._add(b"".join(new))
            if theirs.lost:
                self._loses(MISSING)
        self._say({"origin": origin})

    def _add(self, lines: bytes) -> None:
        # First where others look. Whoever compares the two then never misses one there.
        if self._window:
            append(self._window, lines)
        append(self._path, lines)

    def write(self, tool: str, given: Any, tags: list[str], *, partial: bool) -> None:
        text = json.dumps([tool, given], sort_keys=True, ensure_ascii=False, default=str)
        # Keyed, so that a short secret in a command cannot be found by trying.
        of = hmac.new(self._key, text.encode("utf-8", "replace"), hashlib.sha256).hexdigest()
        self._add(
            _line(
                {
                    "ts": round(time.time(), 3),
                    "server_id": SERVER,
                    "server": SERVER,
                    "tool": tool[:200],
                    "tags": sorted(tags),
                    "of": of[:16],
                    "event": None,
                    "partial": partial,
                }
            )
        )

    # --- Reads that began. If this program fails afterwards, they still count.

    def begin(self, call_id: str, tool: str, transcript: str = "", agent: str = "") -> None:
        """``transcript`` and ``agent`` say where Claude Code writes down how it ends."""
        line = {"started": call_id, "tool": tool[:200], "at": round(time.time(), 3)}
        self._add(_line({**line, "in": transcript, "agent": agent}))

    def end(self, call_id: str) -> None:
        self._add(_line({"ended": call_id}))

    def unfinished(self) -> list[Json]:
        """Also those that began in the window where the session was before."""
        lines = [
            line
            for path in (self._path, self._window)
            for line in (notefile.read(_content(path), self._key).lines if path else [])
        ]
        ended = {line["ended"] for line in lines if "ended" in line}
        begun = notefile.unfinished([line for line in lines if "started" in line])
        return [one for name, one in begun.items() if name not in ended]

    def all(self) -> list[Json]:
        """What the agent read, each thing once."""
        found: dict[tuple[Any, ...], Json] = {}
        for path in (self._path, self._window):
            for line in _said(_content(path)) if path else []:
                note = json.loads(line)
                key = (note["server_id"], note["tool"], *note["tags"], note["of"])
                if key not in found or found[key]["ts"] < note["ts"]:
                    found[key] = note
        return sorted(found.values(), key=lambda note: float(note["ts"]))

    def tidy(self) -> None:
        for entry in os.scandir(self._sessions):
            if entry.stat().st_mtime < time.time() - KEPT_DAYS * 86_400:
                os.unlink(entry.path)


class Ended(NamedTuple):
    given: Any
    text: str = ""
    failed: bool = False
    running: bool = False
    """The model has not got an answer."""


class Transcript:
    """What Claude Code wrote down of a call: the last resort, if the hook did not hear its end."""

    LONGEST = 200_000_000
    WAITS = 1.0
    """Seconds for Claude Code to write down what it has just begun."""

    def __init__(self, current: str, begun: Json) -> None:
        folder = os.path.dirname(current)
        name = os.path.basename(str(begun.get("in") or ""))
        self._begun = float(begun["at"])
        self._paths = [os.path.join(folder, name)] if folder and name else []
        if agent := os.path.basename(str(begun.get("agent") or "")):
            session = name.removesuffix(".jsonl")
            self._paths.insert(
                0, os.path.join(folder, session, "subagents", f"agent-{agent}.jsonl")
            )

    def look(self, call_id: str) -> Ended | None:
        """None if it says nothing about the call."""
        until = time.monotonic() + self.WAITS
        while True:
            found = self._find(call_id)
            recent = time.time() - self._begun < 10 and any(map(os.path.exists, self._paths))
            if found is not None or not recent or time.monotonic() > until:
                return found
            time.sleep(0.05)

    def _find(self, call_id: str) -> Ended | None:
        given: Any = None
        begun = False
        wanted = json.dumps(call_id).encode()
        for path in self._paths:
            try:
                with open(path, "rb") as file:
                    content = file.read(self.LONGEST)
            except OSError:
                continue
            for line in content.splitlines() if wanted in content else ():
                if wanted not in line:
                    continue
                for block in _blocks(line):
                    if block.get("type") == "tool_use" and block.get("id") == call_id:
                        begun, given = True, block.get("input")
                    elif block.get("type") == "tool_result" and block.get("tool_use_id") == call_id:
                        text = "\n".join(_texts(block.get("content")))
                        return Ended(given or {}, text, failed=bool(block.get("is_error")))
        return Ended(given, running=True) if begun else None


def _blocks(line: bytes) -> list[Json]:
    try:
        content = json.loads(line)["message"]["content"]
    except (ValueError, KeyError, TypeError):
        return []
    return [one for one in content if isinstance(one, dict)] if isinstance(content, list) else []


def _texts(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for one in value.values():
            yield from _texts(one)
    elif isinstance(value, list):
        for one in value:
            yield from _texts(one)


_MENTION = re.compile(r"(?:^|\s)@(?:\"([^\"\n]+)\"|(\S+))")


def mentioned(prompt: str) -> Iterator[str]:
    """Files that a person put into a prompt with ``@``. The agent gets them without a tool."""
    for match in _MENTION.finditer(prompt):
        yield re.sub(r"(?:#L\d+(?:-\d+)?)?[.,;:!?)]*$", "", match[1] or match[2])
