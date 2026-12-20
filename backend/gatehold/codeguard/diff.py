"""What a change to a file adds and removes, with line numbers as git counts them.

Lines end at ``\\n`` and nowhere else. Python's ``splitlines`` also ends them at form feeds and some
Unicode characters, and everything after such a character would then be reported on a wrong line.
"""

import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Literal

CONTEXT = 3
SMALL = 250_000
"""Lines before times lines after up to which every line is compared with every other."""
DEEPEST = 20

type Kind = Literal["added", "modified", "deleted", "renamed"]
type Mark = Literal[" ", "+", "-"]


class DiffError(ValueError):
    """The text is not a diff as git writes it."""


@dataclass(frozen=True, slots=True)
class Line:
    mark: Mark
    text: str
    """Without the line break."""
    old: int | None
    new: int | None
    ended: bool = True
    """Whether a line break follows, which the last line of a file may lack."""


@dataclass(frozen=True, slots=True)
class Hunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: tuple[Line, ...]


@dataclass(frozen=True, slots=True)
class FileDiff:
    path: str
    kind: Kind
    old_path: str | None = None
    """If it was renamed or copied."""
    hunks: tuple[Hunk, ...] = field(default=())
    binary: bool = False
    mode: str | None = None
    """The new file mode, if it is new or changed. ``120000`` is a symbolic link."""

    @property
    def lines(self) -> Iterator[Line]:
        return (line for hunk in self.hunks for line in hunk.lines)

    @property
    def added(self) -> list[Line]:
        return [line for line in self.lines if line.mark == "+"]

    @property
    def removed(self) -> list[Line]:
        return [line for line in self.lines if line.mark == "-"]


def split(text: str) -> list[str]:
    """Each with its line break, if it has one."""
    lines = [line + "\n" for line in text.split("\n")]
    last = lines.pop()[:-1]
    return [*lines, last] if last else lines


# --- From two versions of a file


def _matcher_blocks(a: list[str], b: list[str]) -> Iterator[tuple[int, int, int]]:
    for block in SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks():
        if block.size:
            yield block.a, block.b, block.size


def _anchors(a: list[str], b: list[str]) -> list[tuple[int, int]]:
    """Lines that occur once on each side, in an order that both share: the longest such row."""
    in_a, in_b = Counter(a), Counter(b)
    where = {line: i for i, line in enumerate(a) if in_a[line] == 1 and in_b[line] == 1}
    pairs = [(where[line], j) for j, line in enumerate(b) if line in where]
    tops: list[int] = []
    """Per length, the pair that ends a row of that length earliest in ``a``."""
    before: list[int] = []
    for index, (i, _) in enumerate(pairs):
        low, high = 0, len(tops)
        while low < high:
            middle = (low + high) // 2
            if pairs[tops[middle]][0] < i:
                low = middle + 1
            else:
                high = middle
        before.append(tops[low - 1] if low else -1)
        tops[low : low + 1] = [index]
    row = []
    at = tops[-1] if tops else -1
    while at >= 0:
        row.append(pairs[at])
        at = before[at]
    return row[::-1]


def _same(
    a: list[str], b: list[str], at_a: int = 0, at_b: int = 0, depth: int = 0
) -> Iterator[tuple[int, int, int]]:
    """Runs of equal lines, in order. Comparing all pairs takes minutes for a large file, so that is
    only done between lines that are certain to belong together."""
    start = 0
    while start < min(len(a), len(b)) and a[start] == b[start]:
        start += 1
    end = 0
    while end < min(len(a), len(b)) - start and a[-1 - end] == b[-1 - end]:
        end += 1
    if start:
        yield at_a, at_b, start
    inner_a, inner_b = a[start : len(a) - end], b[start : len(b) - end]
    base_a, base_b = at_a + start, at_b + start
    if inner_a and inner_b:
        if len(inner_a) * len(inner_b) <= SMALL:
            for i, j, size in _matcher_blocks(inner_a, inner_b):
                yield base_a + i, base_b + j, size
        elif depth < DEEPEST and (anchors := _anchors(inner_a, inner_b)):
            last_a = last_b = 0
            for i, j in [*anchors, (len(inner_a), len(inner_b))]:
                yield from _same(
                    inner_a[last_a:i],
                    inner_b[last_b:j],
                    base_a + last_a,
                    base_b + last_b,
                    depth + 1,
                )
                if i < len(inner_a):
                    yield base_a + i, base_b + j, 1
                last_a, last_b = i + 1, j + 1
        # Otherwise nothing tells which lines belong together: all of it counts as replaced.
    if end:
        yield at_a + len(a) - end, at_b + len(b) - end, end


def _marked(a: list[str], b: list[str]) -> Iterator[Line]:
    def line(mark: Mark, text: str, old: int | None, new: int | None) -> Line:
        ended = text.endswith("\n")
        return Line(mark, text[:-1] if ended else text, old, new, ended)

    i = j = 0
    for start_a, start_b, size in [*_same(a, b), (len(a), len(b), 0)]:
        for k in range(i, start_a):
            yield line("-", a[k], k + 1, None)
        for k in range(j, start_b):
            yield line("+", b[k], None, k + 1)
        for k in range(size):
            yield line(" ", a[start_a + k], start_a + k + 1, start_b + k + 1)
        i, j = start_a + size, start_b + size


def _hunks(lines: list[Line], context: int) -> Iterator[Hunk]:
    changed = [index for index, line in enumerate(lines) if line.mark != " "]
    ranges: list[list[int]] = []
    for index in changed:
        start, stop = max(0, index - context), min(len(lines), index + context + 1)
        if ranges and start <= ranges[-1][1]:
            ranges[-1][1] = stop
        else:
            ranges.append([start, stop])
    old = new = position = 0  # lines of each side that come before ``position``
    for start, stop in ranges:
        for line in lines[position:start]:
            old += line.old is not None
            new += line.new is not None
        part = tuple(lines[start:stop])
        old_count = sum(line.old is not None for line in part)
        new_count = sum(line.new is not None for line in part)
        # As git does: a side without lines is given the line before.
        yield Hunk(
            old + 1 if old_count else old, old_count, new + 1 if new_count else new, new_count, part
        )
        old, new, position = old + old_count, new + new_count, stop


def compute(
    path: str,
    before: str | None,
    after: str | None,
    *,
    old_path: str | None = None,
    context: int = CONTEXT,
) -> FileDiff:
    """``None`` is a file that does not exist."""
    kind: Kind = "modified"
    if before is None:
        kind = "added"
    elif after is None:
        kind = "deleted"
    elif old_path is not None and old_path != path:
        kind = "renamed"
    renamed = old_path if kind == "renamed" else None
    if "\0" in (before or "") or "\0" in (after or ""):
        return FileDiff(path, kind, renamed, binary=True)
    lines = list(_marked(split(before or ""), split(after or "")))
    return FileDiff(path, kind, renamed, tuple(_hunks(lines, context)))


def edited(text: str, old: str, new: str, *, everywhere: bool = False) -> str | None:
    """As an agent's edit would leave the text. None if the edit does not apply."""
    if not old:
        return new if not text else None
    found = text.count(old)
    if not found or (found > 1 and not everywhere):
        return None
    return text.replace(old, new)


# --- From git

_HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_ESCAPE = re.compile(rb'\\([0-7]{3}|[abtnvfr"\\])')
_ESCAPED = {
    b"a": b"\a", b"b": b"\b", b"t": b"\t", b"n": b"\n", b"v": b"\v", b"f": b"\f", b"r": b"\r",
    b'"': b'"', b"\\": b"\\",
}  # fmt: skip


def _unquoted(name: str) -> str:
    """Git quotes names with unusual characters, byte by byte."""
    if len(name) < 2 or not (name[0] == name[-1] == '"'):
        return name
    raw = _ESCAPE.sub(
        lambda m: _ESCAPED.get(m[1]) or bytes([int(m[1], 8) & 255]),
        name[1:-1].encode("utf-8", "surrogateescape"),
    )
    return raw.decode("utf-8", "replace")


def _named(line: str) -> str | None:
    """From a ``---`` or ``+++`` line. A name with spaces is followed by a tab."""
    name = _unquoted(line[4:].removesuffix("\t"))
    return None if name == "/dev/null" else name[2:]


def _from_header(line: str) -> str:
    """Only used if nothing else names the file, and then both names are the same."""
    rest = line.removeprefix("diff --git ")
    if rest.endswith('"'):
        return _unquoted('"' + rest[:-1].rpartition('"')[2] + '"')[2:]
    return rest[len(rest) // 2 + 1 :][2:]


class _Parser:
    def __init__(self, text: str) -> None:
        self.lines = text.split("\n")
        if self.lines[-1] == "":
            self.lines.pop()
        self.at = 0

    def peek(self) -> str | None:
        return self.lines[self.at] if self.at < len(self.lines) else None

    def files(self) -> Iterator[FileDiff]:
        while (line := self.peek()) is not None:
            if line.startswith("diff --git "):
                yield self.file()
            elif line.startswith(("diff --cc ", "diff --combined ")):
                raise DiffError("a merge has to be compared with one parent")
            else:
                self.at += 1  # the commit that the changes belong to

    def file(self) -> FileDiff:
        name = _from_header(self.lines[self.at])
        self.at += 1
        old: str | None = name
        new: str | None = name
        kind: Kind = "modified"
        mode = None
        binary = False
        hunks = []
        while (line := self.peek()) is not None and not line.startswith("diff --"):
            if line.startswith("@@ "):
                hunks.append(self.hunk())
                continue
            self.at += 1
            if line.startswith("new file mode "):
                kind, mode = "added", line[14:]
            elif line.startswith("deleted file mode "):
                kind = "deleted"
            elif line.startswith("new mode "):
                mode = line[9:]
            elif line.startswith(("rename from ", "copy from ")):
                kind, old = "renamed", _unquoted(line.partition(" from ")[2])
            elif line.startswith(("rename to ", "copy to ")):
                new = _unquoted(line.partition(" to ")[2])
            elif line.startswith("--- "):
                old = _named(line) or old
            elif line.startswith("+++ "):
                new = _named(line) or new
            elif line.startswith(("Binary files ", "GIT binary patch")):
                binary = True
        path = (old if kind == "deleted" else new) or name
        return FileDiff(
            path, kind, old if kind == "renamed" else None, tuple(hunks), binary=binary, mode=mode
        )

    def hunk(self) -> Hunk:
        match = _HUNK.match(self.lines[self.at])
        if match is None:
            raise DiffError("not the start of a hunk")
        self.at += 1
        old, old_count = int(match[1]), int(match[2] or 1)
        new, new_count = int(match[3]), int(match[4] or 1)
        left_old, left_new = old_count, new_count
        at_old, at_new = old, new
        lines: list[Line] = []
        # By the announced number of lines: a removed line can itself look like a header.
        while left_old > 0 or left_new > 0:
            raw = self.peek()
            if raw is None:
                raise DiffError("a hunk is cut off")
            self.at += 1
            mark, text = raw[:1], raw[1:]
            if mark == "\\":
                self._unended(lines)
            elif mark == "+":
                lines.append(Line("+", text, None, at_new))
                at_new, left_new = at_new + 1, left_new - 1
            elif mark == "-":
                lines.append(Line("-", text, at_old, None))
                at_old, left_old = at_old + 1, left_old - 1
            elif mark in (" ", ""):  # some programs drop the space of an empty line
                lines.append(Line(" ", text, at_old, at_new))
                at_old, at_new = at_old + 1, at_new + 1
                left_old, left_new = left_old - 1, left_new - 1
            else:
                raise DiffError("not a line of a hunk")
        if left_old or left_new:
            raise DiffError("a hunk has other lines than it says")
        if (self.peek() or "").startswith("\\"):
            self.at += 1
            self._unended(lines)
        return Hunk(old, old_count, new, new_count, tuple(lines))

    @staticmethod
    def _unended(lines: list[Line]) -> None:
        if not lines:
            raise DiffError("not a line of a hunk")
        last = lines[-1]
        lines[-1] = Line(last.mark, last.text, last.old, last.new, ended=False)


def parse(text: str) -> list[FileDiff]:
    """Reads what ``git diff`` writes with the prefixes ``a/`` and ``b/`` and without colors."""
    return list(_Parser(text).files())


def render(hunks: Iterable[Hunk]) -> str:
    """The hunks as git writes them, without the file names."""
    out = []
    for hunk in hunks:
        old = f"{hunk.old_start},{hunk.old_count}"
        new = f"{hunk.new_start},{hunk.new_count}"
        out.append(f"@@ -{old} +{new} @@")
        for line in hunk.lines:
            out.append(line.mark + line.text)
            if not line.ended:
                out.append("\\ No newline at end of file")
    return "".join(line + "\n" for line in out)
