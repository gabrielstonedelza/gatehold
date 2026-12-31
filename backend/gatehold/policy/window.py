"""What the agent has read in this window, shared by all wrappers of the window.

Each server has a ``gatehold wrap`` process of its own, and a theft takes two of them: one reads,
another sends. So the wrapper that carries an answer writes a note about it into a file, before the
agent gets the answer. Whoever is asked to pass on a call looks into that file first. The agent
cannot send what it has not received yet, so the note is there in time. The server is not needed.

A window is the process that started the wrappers. Notes say what kind of thing was read, when and
through which tool, never what was in it.
"""

import contextlib
import hashlib
import hmac
import json
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

import structlog

from gatehold.events import Earlier
from gatehold.policy.processes import (
    Process,
    append,
    file_name,
    find_window,
    host,
    running_processes,
)

log = structlog.get_logger(__name__)


@dataclass(frozen=True)
class Note:
    """The agent got an answer."""

    ts: float
    server_id: str
    server: str
    tool: str
    tags: tuple[str, ...] = ()
    of: str = ""
    """Identifies what was asked for, so that reading the same thing twice is one thing."""
    event: str | None = None
    partial: bool = False
    """The answer was too long to be searched, and could hold anything."""

    @property
    def earlier(self) -> Earlier:
        return Earlier(
            ts=self.ts,
            server=self.server,
            tool=self.tool,
            tags=list(self.tags),
            event_id=self.event,
        )


@dataclass(frozen=True)
class Seen:
    """What a window has read."""

    notes: tuple[Note, ...] = ()
    lost: bool = False
    """Somebody changed the notes, or they cannot be read: anything may have been read."""
    window: str = ""
    maybe: tuple[Note, ...] = ()
    """What another window of the same agent may have read instead. Nobody is held for it."""


def fingerprint(key: bytes, *what: Any) -> str:
    # Keyed, so that a short secret in the arguments cannot be found by trying.
    text = json.dumps(what, sort_keys=True, ensure_ascii=False, default=str)
    return hmac.new(key, text.encode("utf-8", "replace"), hashlib.sha256).hexdigest()


MAX_NOTES = 20_000


class Window:
    """The notes of one window. Without a file, only of what this process carried itself."""

    def __init__(
        self, path: Path | None = None, key: bytes = b"", *, shared: "Window | None" = None
    ) -> None:
        """``shared`` is for an agent of which nobody can tell in which window it is: what any of
        its windows read."""
        self.path = path
        self.key = key or uuid4().bytes
        self._shared = shared
        self._me = uuid4().hex
        self._lock = threading.Lock()
        self._notes: dict[tuple[str, str, tuple[str, ...], str, bool], Note] = {}
        self._offset = 0
        self._state: tuple[int, int, int] | None = None
        self._mine: tuple[int, bytes] | None = None
        """Where this process's own line is, and what it says. If it is gone, somebody was at it."""
        self._lost = False
        self.id: str = path.stem if path else shared.id if shared else self._me

    @classmethod
    def open(
        cls,
        folder: Path,
        process: Process | None,
        key: bytes,
        running: dict[int, str] | None = None,
    ) -> "Window":
        """The window that belongs to a process. ``running`` are the start times of the processes
        there are: the notes of all others are removed."""
        if process is None:
            log.warning("window_unknown", effect="only what this server returned counts as read")
            return cls(None, key)
        window = cls(folder / file_name(process), key)
        try:
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            window._arrive()
        except OSError as error:
            log.error("notes_not_written", error=type(error).__name__)
            window._lost = True
        if running is not None:
            _remove_old(folder, running)
        return window

    @property
    def placed(self) -> bool:
        """Whether somebody looked whose window it is."""
        return self.path is not None or self._shared is not None

    @property
    def folder(self) -> Path | None:
        return self.path.parent if self.path else None

    def lose(self) -> None:
        """Something went wrong while an answer was looked at."""
        self._lost = True

    def _arrive(self) -> None:
        line = json.dumps({"here": self._me}).encode() + b"\n"
        self._append(line)
        assert self.path is not None  # noqa: S101 (only called with a file)
        content = self.path.read_bytes()
        self._mine = (content.index(line), line)

    def _append(self, line: bytes) -> None:
        assert self.path is not None  # noqa: S101 (only called with a file)
        append(self.path, line)

    def fingerprint(self, *what: Any) -> str:
        return fingerprint(self.key, *what)

    def write(self, note: Note) -> None:
        """Raises ``OSError`` if other wrappers cannot learn of it."""
        if self._shared is not None:
            self._shared.write(note)
        with self._lock:
            self._keep(note)
            if self.path is None:
                return
            line = {
                "ts": round(note.ts, 3),
                "server_id": note.server_id,
                "server": note.server,
                "tool": note.tool,
                "tags": list(note.tags),
                "of": note.of[:16],
                "event": note.event,
                "partial": note.partial,
            }
            self._append(json.dumps(line, separators=(",", ":")).encode() + b"\n")

    def _keep(self, note: Note) -> None:
        key = (note.server_id, note.tool, note.tags, note.of[:16], note.partial)
        known = self._notes.get(key)
        if known is None or known.ts <= note.ts:
            self._notes[key] = note
        if len(self._notes) > MAX_NOTES:
            # What was nothing special goes first.
            plain = [key for key, one in self._notes.items() if not one.tags and not one.partial]
            for old in (plain or list(self._notes))[: MAX_NOTES // 4]:
                del self._notes[old]

    def read(self) -> Seen:
        with self._lock:
            if self.path is not None:
                try:
                    self._catch_up(self.path)
                except (OSError, ValueError, KeyError, TypeError) as error:
                    if not self._lost:
                        log.error("notes_unreadable", error=type(error).__name__)
                    self._lost = True
            maybe = self._shared.read().notes if self._shared is not None else ()
            mine = tuple(self._notes.values())
            return Seen(mine, self._lost, self.id, tuple(set(maybe) - set(mine)))

    def _catch_up(self, path: Path) -> None:
        """Read what was added since the last time. The rest is known."""
        found = path.stat()
        state = (found.st_ino, found.st_size, found.st_mtime_ns)
        if state == self._state:
            return
        with path.open("rb") as file:
            if self._mine is not None:
                where, line = self._mine
                file.seek(where)
                if file.read(len(line)) != line:
                    raise ValueError("this process's own line is gone")
            if found.st_size < self._offset:
                raise ValueError("the file became shorter")
            file.seek(self._offset)
            added = file.read()
        complete = added[: added.rfind(b"\n") + 1]
        for text in complete.splitlines():
            line_ = json.loads(text)
            if "here" in line_:
                continue
            self._keep(
                Note(
                    ts=float(line_["ts"]),
                    server_id=str(line_["server_id"]),
                    server=str(line_["server"]),
                    tool=str(line_["tool"]),
                    tags=tuple(map(str, line_["tags"])),
                    of=str(line_["of"]),
                    event=line_["event"],
                    partial=bool(line_["partial"]),
                )
            )
        if complete != added:
            raise ValueError("a line is cut off")
        self._offset += len(added)
        # Of before it was read: if something was added meanwhile, it is read next time.
        self._state = state


NEW_S = 600
"""A process may have started after the list was made. Newer files are left alone."""


def _remove_old(folder: Path, running: dict[int, str]) -> None:
    for path in folder.glob("*.jsonl"):
        pid, _, rest = path.name.partition("-")
        if not pid.isdecimal() or not rest.startswith(host()):
            continue
        started = running.get(int(pid))
        if started is None or file_name(Process(int(pid), started)) != path.name:
            with contextlib.suppress(OSError):
                if time.time() - path.stat().st_mtime > NEW_S:
                    path.unlink()


# --- For wrappers


def window_of(folder: Path, parent: int, key: bytes) -> Window:
    """The window that this wrapper belongs to."""
    try:
        processes = running_processes()
    except Exception as error:
        log.warning("processes_unknown", error=type(error).__name__)
        return Window.open(folder, None, key)
    started = {pid: found.started for pid, found in processes.items()}
    return Window.open(folder, find_window(processes.get, parent), key, started)


class Later:
    """A window that is looked for while other things go on: that takes a moment."""

    def __init__(self, find: Callable[[], Window], key: bytes = b"") -> None:
        self.key = key
        self._find = find
        self._lock = threading.Lock()
        self._waiting: list[Note] = []
        self._found: Window | None = None
        self._thread = threading.Thread(target=self._run, name="gatehold-window", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        try:
            found = self._find()
        except Exception as error:
            log.warning("window_unknown", error=type(error).__name__)
            found = Window(None, self.key)
        with self._lock:
            self._found = found
            for note in self._waiting:
                self._write(note)

    @property
    def ready(self) -> bool:
        return self._found is not None

    def _write(self, note: Note) -> None:
        assert self._found is not None  # noqa: S101 (only called once it is there)
        try:
            self._found.write(note)
        except OSError as error:
            log.error("note_not_written", error=type(error).__name__)

    def soon(self, note: Note) -> None:
        """Write it once the window is known. Only for as long as no policy needs it."""
        with self._lock:
            if self._found is None:
                self._waiting.append(note)
            else:
                self._write(note)

    def __call__(self) -> Window:
        self._thread.join()
        assert self._found is not None  # noqa: S101 (the thread always sets it)
        return self._found
