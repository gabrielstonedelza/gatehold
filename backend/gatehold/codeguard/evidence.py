"""What is kept of a change: its lines without secrets, and of limited length."""

import hashlib
import re
from dataclasses import dataclass, replace

from gatehold.codeguard.diff import FileDiff, Hunk, Line, render, split
from gatehold.proxy.redact import Redactor

MAX_DIFF = 64_000
"""Characters kept per file."""
MAX_LINE = 2_000
MAX_WHOLE = 900_000
"""Characters of one file or hunk that are searched for secrets."""

CUT = "…[truncated]"
_KEY_LINES = 3
_KEY_LINE = re.compile(r"[A-Za-z0-9+/]{60,76}={0,2}")
_KEY_EDGE = re.compile(r"-----(BEGIN|END) [A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----")
_KEY_REDACTED = "«redacted:private_key:****»"


@dataclass(frozen=True)
class Evidence:
    diff: str
    hunk_hash: str
    """Of the redacted lines that changed, to recognize them in a commit. Not of the original ones:
    a short secret could be guessed from its hash. So equal hashes do not prove equal code, and
    nothing may be allowed because of one."""
    credentials: frozenset[str]
    """Kinds of real-looking credentials in the lines that the change adds."""


def _lines(text: str) -> tuple[list[str], set[str]]:
    """Redacted, and as many as there were."""
    redactor = Redactor(keep_lines=True)
    count = len(split(text))
    lines = [line.removesuffix("\n") for line in split(redactor.text(text))]
    # What was too long to be searched is gone, and may not move the lines that are left.
    lines = [*lines, *[CUT] * (count - len(lines))][:count]
    return lines, redactor.credentials


def _side(hunk: Hunk, number: str, *, known: bool) -> dict[int, str]:
    """One side of a hunk, redacted. Unless the rest of the file is ``known`` to have no private
    key, one can start before the hunk or end after it, and nothing says what its lines are."""
    lines = [line for line in hunk.lines if getattr(line, number) is not None]
    texts = [line.text for line in lines]
    edges = [(i, m[1]) for i, text in enumerate(texts) if (m := _KEY_EDGE.search(text))]
    inside = [False] * len(texts)
    if edges and edges[0][1] == "END":
        inside[: edges[0][0]] = [True] * edges[0][0]
    run = 0
    for i, text in enumerate([*texts, ""]):
        if not known and _KEY_LINE.fullmatch(text.strip("\r \t\"'+,\\")):
            run += 1
            continue
        if run >= _KEY_LINES:
            inside[i - run : i] = [True] * run
        run = 0
    redacted, _ = _lines("".join(text + "\n" for text in texts))
    return {
        getattr(line, number): _KEY_REDACTED if hidden else text
        for line, text, hidden in zip(lines, redacted, inside, strict=True)
    }


def _whole(text: str | None) -> dict[int, str] | None:
    """All lines of a file with a private key, the only secret that has several. This takes long for
    a large file, so for others only the hunks are searched."""
    if text is None or len(text) > MAX_WHOLE or "PRIVATE KEY" not in text:
        return None
    return dict(enumerate(_lines(text)[0], start=1))


def _has_no_key(text: str | None) -> bool:
    return text is not None and "PRIVATE KEY" not in text


def _short(text: str) -> str:
    return text if len(text) <= MAX_LINE else text[:MAX_LINE] + CUT


def collect(diff: FileDiff, before: str | None = None, after: str | None = None) -> Evidence:
    """``before`` and ``after`` are the whole file, if known."""
    old_file, new_file = _whole(before), _whole(after)
    digest = hashlib.sha256()
    hunks = []
    length, full = 0, False
    for hunk in diff.hunks:
        # Never more than is kept: a generated file can have millions of lines.
        if full:
            break
        size = 0
        part = []
        for line in hunk.lines:
            if size > MAX_WHOLE:
                break
            size += len(line.text) + 1
            part.append(line)
        seen = replace(hunk, lines=tuple(part))
        old = old_file or _side(seen, "old", known=_has_no_key(before))
        new = new_file or _side(seen, "new", known=_has_no_key(after))
        lines: list[Line] = []
        for line in part:
            number = line.old if line.new is None else line.new
            side = old if line.new is None else new
            text = side[number or 0]
            if line.mark != " ":
                digest.update(f"{line.mark}{text}\n".encode("utf-8", "replace"))
            length += min(len(text), MAX_LINE) + 2
            if length > MAX_DIFF:
                full = True
            else:
                lines.append(replace(line, text=_short(text)))
        hunks.append(replace(hunk, lines=tuple(lines)))
    text = render(hunks)
    if full:
        text += CUT + "\n"
    found = Redactor()
    found.text("\n".join(line.text for line in diff.added))
    return Evidence(text, digest.hexdigest(), frozenset(found.credentials))
