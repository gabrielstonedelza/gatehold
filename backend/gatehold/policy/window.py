"""What the agent has read in this window, shared by all wrappers of the window.

Each server has a ``gatehold wrap`` process of its own, and a theft takes two of them: one reads,
another sends. So the wrapper that carries an answer writes a note about it into a file, before the
agent gets the answer. Whoever is asked to pass on a call looks into that file first. The agent
cannot send what it has not received yet, so the note is there in time. The server is not needed.

A window is the agent's process that started the wrappers. Notes say what kind of thing was read,
when and through which tool, never what was in it. They may only grow: whoever finds that something
in them changed says so in the file, and that counts as a sensitive read.
"""

import contextlib
import hashlib
import hmac
import json
import os
import threading
import time
from collections.abc import Callable, Collection
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

import structlog

from gatehold.events import Earlier
from gatehold.policy import notefile
from gatehold.policy.processes import (
    CLAUDE_CODE,
    EDITORS,
    Found,
    Process,
    Running,
    among,
    file_name,
    host,
    locate,
    older_wrappers,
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
    unknown: bool = False
    """Nobody can tell which window this is, so it may have read anything."""


def fingerprint(key: bytes, *what: Any) -> str:
    # Keyed, so that a short secret in the arguments cannot be found by trying.
    text = json.dumps(what, sort_keys=True, ensure_ascii=False, default=str)
    return hmac.new(key, text.encode("utf-8", "replace"), hashlib.sha256).hexdigest()


MAX_NOTES = 20_000


class Window:
    """The notes of one window. Without a file, only of what this process carried itself."""

    def __init__(
        self,
        path: Path | None = None,
        key: bytes = b"",
        *,
        shared: "Window | None" = None,
        unknown: bool = False,
    ) -> None:
        """``unknown`` is for an agent of which nobody can tell in which window it is. ``shared``
        then has what any of its windows read."""
        self.path = path
        self.key = key or uuid4().bytes
        self.found = Found()
        self._shared = shared
        self._unknown = unknown
        self._me = uuid4().hex
        self._lock = threading.Lock()
        self._notes: dict[tuple[str, str, tuple[str, ...], str, bool], Note] = {}
        self._before = b""
        """All that was read of the file, which has to stay as it was. Not a digest: to make one,
        Python lets its other threads go first, and a call would wait for them."""
        self._state: tuple[int, int, int, int] | None = None
        self._cleared = ""
        self._lost = False
        """Says the file."""
        self._unreadable = False
        self._owed = False
        """Something is not in the file that the others should know."""
        self._older: set[int] = set()
        self.look_again: Callable[[], Path | None] | None = None
        """For a window that may become known later."""
        self._looked = 0.0
        self.id: str = path.stem if path else shared.id if shared else self._me

    @classmethod
    def open(
        cls,
        folder: Path,
        process: Process | None,
        key: bytes,
        running: dict[int, str] | None = None,
        *,
        found: Found | None = None,
    ) -> "Window":
        """The window that belongs to a process. ``running`` are the start times of the processes
        there are: the notes of all others are removed."""
        if process is None:
            log.warning("window_unknown", effect="policies that look back hold what it sends")
            window = cls(None, key, unknown=True)
            window.found = found or Found()
            return window
        window = cls(folder / file_name(process), key)
        window.found = found or Found(process)
        window._settle(folder)
        if running is not None:
            if window.found.kind in EDITORS:
                window._take_over(folder, running)
            _remove_old(folder, running)
        return window

    def _settle(self, folder: Path) -> None:
        try:
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._say(
                here=self._me, pid=os.getpid(), parent=self._parent, at=time.time(),
                kind=self.found.kind,
            )  # fmt: skip
            self._catch_up()
        except OSError as error:
            log.error("notes_not_written", error=type(error).__name__)
            self._owed = True

    @property
    def _parent(self) -> str:
        parent = self.found.parent
        return f"{parent.pid} {parent.started}" if parent else ""

    @property
    def placed(self) -> bool:
        """Whether somebody looked whose window it is."""
        return self.path is not None or self._unknown

    @property
    def unknown(self) -> bool:
        return self._unknown

    @property
    def folder(self) -> Path | None:
        return self.path.parent if self.path else None

    def lose(self) -> None:
        """Something went wrong while an answer was looked at."""
        self._owed = True

    def close(self) -> None:
        """This process ends."""
        with contextlib.suppress(OSError):
            if self.path is not None:
                self._say(gone=self._me, at=time.time())

    def _say(self, **what: Any) -> None:
        assert self.path is not None  # noqa: S101 (only called with a file)
        notefile.append(self.path, _line(what))

    def fingerprint(self, *what: Any) -> str:
        return fingerprint(self.key, *what)

    def write(self, note: Note) -> None:
        """Raises ``OSError`` if other wrappers cannot learn of it."""
        if self._shared is not None:
            self._shared.write(note)
        with self._lock:
            self._keep(note)
            self._find_out()
            if self.path is None:
                return
            try:
                line = (notefile.MISSING if self._owed else b"") + _said(note)
                fresh = self._state is not None and self._state == _state(self.path)
                notefile.append(self.path, line)
                if fresh and not self._owed:
                    self._know(line)
                self._owed = False
            except OSError:
                self._owed = True
                raise

    def _know(self, line: bytes) -> None:
        """What this process just added need not be read again, if nobody else was there."""
        assert self.path is not None  # noqa: S101 (only called with a file)
        after = _state(self.path)
        if after[1] == len(self._before) + len(line):
            self._before += line
            self._state = after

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

    def _find_out(self) -> None:
        """Looks whether an unknown window is known by now."""
        moment = time.monotonic()
        if self.path is not None or self.look_again is None or moment - self._looked < LOOK_EVERY_S:
            return
        self._looked = moment
        try:
            path = self.look_again()
        except (OSError, ValueError):
            return
        if path is None:
            return
        mine = list(self._notes.values())
        self.path, self.id = path, path.stem
        self._settle(path.parent)
        self._unknown = False
        for note in mine:
            try:
                notefile.append(path, _said(note))
            except OSError:
                self._owed = True

    @property
    def with_older(self) -> bool:
        return bool(self._older)

    def older(self, wrappers: set[int]) -> None:
        """Processes that carry calls of this window and write no notes, because they are older."""
        self._older = wrappers

    def read(self) -> Seen:
        with self._lock:
            self._find_out()
            if self.path is not None:
                try:
                    self._catch_up()
                    self._unreadable = False
                except (OSError, ValueError, KeyError, TypeError) as error:
                    if not self._unreadable:
                        log.error("notes_unreadable", error=type(error).__name__)
                    self._unreadable = True
            self._older = {pid for pid in self._older if _runs(pid)}
            mine = dict.fromkeys(self._notes.values())
            if self._shared is not None:
                mine |= dict.fromkeys(self._shared.read().notes)
            return Seen(
                tuple(mine),
                self._lost or self._owed or self._unreadable,
                self.id,
                self._unknown or bool(self._older),
            )

    def _catch_up(self) -> None:
        """Read what was added since the last time. The rest is known, and has to be the same."""
        assert self.path is not None  # noqa: S101 (only called with a file)
        try:
            state = _state(self.path)
            if state == self._state:
                return
            content = self.path.read_bytes()
        except FileNotFoundError:
            self._was_changed()
            return
        same = content.startswith(self._before)
        found = notefile.read(content, self.key, len(self._before) if same else 0)
        if not same and found.cleared in ("", self._cleared):
            self._was_changed()
            return
        self._take(content, found, same=same)
        if len(content) > found.end:
            raise ValueError("a line is cut off")
        # Of before it was read: if something was added meanwhile, it is read next time.
        self._state = state

    def _was_changed(self) -> None:
        """Somebody was at the notes. The others may not notice, so it is written down."""
        assert self.path is not None  # noqa: S101 (only called with a file)
        log.error("notes_changed", effect="counts as if the agent had read something sensitive")
        self._lost = True
        notefile.append(self.path, notefile.CHANGED)
        state, content = _state(self.path), self.path.read_bytes()
        self._take(content, notefile.read(content, self.key), same=False)
        self._lost, self._state = True, state

    def _take(self, content: bytes, found: notefile.State, *, same: bool) -> None:
        for line in found.lines:
            if "ts" in line:
                self._keep(_note(line))
        self._before = content[: found.end]
        if found.cleared:
            self._cleared = found.cleared
        self._lost = found.lost or (self._lost and same and not found.cleared)

    # --- An editor that starts its extensions again

    def _take_over(self, folder: Path, running: dict[int, str]) -> None:
        """VS Code goes on with a chat in another process. What the old one read is still there."""
        assert self.path is not None  # noqa: S101 (only called with a file)
        if not self._parent:
            return
        own = notefile.read(self.path.read_bytes(), self.key).lines
        since = min((one["at"] for one in own if "here" in one), default=time.time())
        taken = {one["took"] for one in own if "took" in one}
        for path in folder.glob("*.jsonl"):
            if path == self.path or path.name in taken or _still_runs(path, running):
                continue
            with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
                content = path.read_bytes()
                old = notefile.read(content, self.key)
                here = {one["here"]: one for one in old.lines if "here" in one}
                if not any(one["parent"] == self._parent for one in here.values()):
                    continue
                gone = {one["gone"]: float(one["at"]) for one in old.lines if "gone" in one}
                # One that did not say when it ended was killed, and nobody knows when.
                if here.keys() <= gone.keys() and max(gone.values()) < since - GOES_ON_S:
                    continue
                notes = b"".join(_line(one) for one in old.lines if "ts" in one)
                mark = notefile.MISSING if old.lost or old.end < len(content) else b""
                notefile.append(self.path, notes + mark + _line({"took": path.name}))


LOOK_EVERY_S = 0.5
GOES_ON_S = 60
"""An editor starts its extensions again at once. A window that opens later is another one."""


def _state(path: Path) -> tuple[int, int, int, int]:
    found = path.stat()
    # Nobody can set the last one, so a file that was changed cannot look as before.
    return found.st_ino, found.st_size, found.st_mtime_ns, found.st_ctime_ns


def _runs(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        pass
    return True


def _line(what: dict[str, Any]) -> bytes:
    return json.dumps(what, separators=(",", ":")).encode() + b"\n"


def _said(note: Note) -> bytes:
    return _line(
        {
            "ts": round(note.ts, 3),
            "server_id": note.server_id,
            "server": note.server,
            "tool": note.tool,
            "tags": list(note.tags),
            "of": note.of[:16],
            "event": note.event,
            "partial": note.partial,
        }
    )


def _note(line: dict[str, Any]) -> Note:
    return Note(
        ts=float(line["ts"]),
        server_id=str(line["server_id"]),
        server=str(line["server"]),
        tool=str(line["tool"]),
        tags=tuple(map(str, line["tags"])),
        of=str(line["of"]),
        event=line["event"],
        partial=bool(line["partial"]),
    )


NEW_S = 600
"""A process may have started after the list was made. Newer files are left alone."""


def _still_runs(path: Path, running: dict[int, str]) -> bool:
    """Also true for one of another computer, of which nobody here can tell."""
    pid, _, rest = path.name.partition("-")
    if not pid.isdecimal() or not rest.startswith(host()):
        return True
    started = running.get(int(pid))
    return started is not None and file_name(Process(int(pid), started)) == path.name


def _remove_old(folder: Path, running: dict[int, str]) -> None:
    for path in folder.glob("*.jsonl"):
        if not _still_runs(path, running):
            with contextlib.suppress(OSError):
                if time.time() - path.stat().st_mtime > NEW_S:
                    path.unlink()


# --- For wrappers


SESSION = "CLAUDE_CODE_SESSION_ID"
"""Claude Code tells it to what it starts. Everything that is started from there has it too, so it
only counts together with the process."""
LOOK_FOR_OLDER_S = 15.0
"""After that long, whoever started together with this has said that it is there."""


def session_file(folder: Path, session: str) -> Path:
    """Where the hook of Claude Code keeps notes."""
    digest = hashlib.sha256(session.encode("utf-8", "replace")).hexdigest()
    return folder / "sessions" / f"{digest[:32]}.jsonl"


def _by_session(folder: Path, session: str, above: Process) -> Path | None:
    """The window of a session, if it is the agent above, as the hook wrote down."""
    try:
        lines = notefile.read(session_file(folder, session).read_bytes(), b"").lines
    except FileNotFoundError:
        return None
    last = next((str(line["window"]) for line in reversed(lines) if "window" in line), "")
    return folder / last if last == file_name(above) else None


def window_of(folder: Path, parent: int, key: bytes, known: Collection[str] = ()) -> Window:
    """The window that this wrapper belongs to."""
    try:
        processes = running_processes()
    except Exception as error:
        log.warning("processes_unknown", error=type(error).__name__)
        return Window.open(folder, None, key)
    started = {pid: found.started for pid, found in processes.items()}
    found = locate(among(processes), parent, known)
    window = Window.open(folder, found.window, key, started, found=found)
    session = os.environ.get(SESSION)
    if found.window is None and found.above and found.kind == CLAUDE_CODE and session:
        above = found.above
        window.look_again = lambda: _by_session(folder, session, above)
    if found.window is not None and _wrappers_before(processes):
        timer = threading.Timer(LOOK_FOR_OLDER_S, look_for_older, (window, processes))
        timer.daemon = True
        timer.start()
    return window


def _wrappers_before(processes: dict[int, Running]) -> bool:
    return any("gatehold wrap" in found.command for found in processes.values())


def look_for_older(window: Window, processes: dict[int, Running]) -> None:
    """Those that ran already when this started, and never said that they are there."""
    if window.path is None or window.found.window is None:
        return
    with contextlib.suppress(OSError, ValueError):
        lines = notefile.read(window.path.read_bytes(), window.key).lines
        here = {int(line["pid"]) for line in lines if "here" in line and "pid" in line}
        older = older_wrappers(processes, window.found.window, here)
        window.older({pid for pid in older if _runs(pid)})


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
            found = Window(None, self.key, unknown=True)
        with self._lock:
            self._found = found
            for note in self._waiting:
                self._write(note)

    @property
    def ready(self) -> bool:
        return self._found is not None

    def wait(self, seconds: float) -> None:
        self._thread.join(seconds)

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
