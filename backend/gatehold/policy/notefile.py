"""The files with what a window or a session read. They may only grow.

``gatehold-hook`` uses this too, before and after what an agent does, so it only imports small parts
of the standard library.
"""

import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any, NamedTuple

type Json = dict[str, Any]

CUT = b'{"lost":"cut"}\n'
CHANGED = b'{"lost":"changed"}\n'
MISSING = b'{"lost":"missing"}\n'


def append(path: Path | str, line: bytes) -> None:
    """Raises ``OSError`` if it is not there afterwards."""
    flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        size = os.fstat(descriptor).st_size
        if size and os.pread(descriptor, 1, size - 1) != b"\n":
            # The disk was full for a moment. Whatever that note said is gone.
            line = b"\n" + CUT + line
        # One write, so that lines of several processes cannot mix.
        if os.write(descriptor, line) != len(line):
            raise OSError("the note was cut off")
    finally:
        os.close(descriptor)


def is_note(line: bytes) -> bool:
    return line.startswith(b'{"ts"')


def _signed(key: bytes, digest: str) -> str:
    return hmac.new(key, b"cleared\0" + digest.encode(), hashlib.sha256).hexdigest()


def clear_line(key: bytes, content: bytes) -> bytes:
    """An administrator looked at the notes as they are, and what was lost no longer counts."""
    digest = hashlib.sha256(content).hexdigest()
    return json.dumps({"cleared": digest, "by": _signed(key, digest)}).encode() + b"\n"


class State(NamedTuple):
    lines: list[Json]
    """Those that can be read, without what only says that something is lost."""
    lost: bool
    """Notes are missing or were changed, and nobody looked at it since."""
    cleared: str
    """Identifies the last time that somebody did."""
    end: int
    """Up to where it was read. What follows is a line that is not complete."""


def read(content: bytes, key: bytes, start: int = 0) -> State:
    """From ``start`` on, which has to be the beginning of a line."""
    lines: list[Json] = []
    lost, cleared = False, ""
    end = content.rfind(b"\n") + 1
    at = start
    for raw in content[start:end].splitlines(keepends=True):
        try:
            line = json.loads(raw)
            known = isinstance(line, dict)
        except ValueError:
            known = False
        if not known or "lost" in line:
            lost = True
        elif "cleared" in line:
            digest = hashlib.sha256(content[:at]).hexdigest()
            if line["cleared"] == digest and hmac.compare_digest(
                str(line.get("by")), _signed(key, digest)
            ):
                lost, cleared = False, digest
        else:
            lines.append(line)
        at += len(raw)
    return State(lines, lost, cleared, max(end, start))


UNFINISHED = "source:unfinished"
"""On a read that began and of which nobody said how it ended."""


def unfinished(lines: list[Json], before: dict[str, Json] | None = None) -> dict[str, Json]:
    """The reads that began, by their id, after what is known from ``before``."""
    found = before or {}
    for line in lines:
        if "started" in line:
            found[str(line["started"])] = line
        elif "ended" in line:
            found.pop(str(line["ended"]), None)
    return found


def clear(path: Path, key: bytes) -> bool:
    """Whether what was lost no longer counts."""
    for _ in range(5):
        content = path.read_bytes()
        if content and not content.endswith(b"\n"):
            append(path, b"")
            continue
        if not read(content, key).lost:
            return True
        append(path, clear_line(key, content))
        # Somebody may have written meanwhile. Then it says nothing about that.
    return not read(path.read_bytes(), key).lost
