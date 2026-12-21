"""A changed file, in the form that the rules read."""

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cached_property
from itertools import accumulate

from gatehold.codeguard.diff import FileDiff, Line
from gatehold.codeguard.rules import Found, Rule
from gatehold.codeguard.zones import is_about_code, normalize

LONGEST_LINE = 4_000
"""Characters of a line that the rules search. What hides behind more is a finding by itself."""

_PYTHON = {".py", ".pyi", ".pyx", ".pyw"}
_SCRIPT = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte"}
_SHELL = {".sh", ".bash", ".zsh", ".ksh", ".fish"}
_OTHER_CODE = {
    ".go", ".java", ".kt", ".kts", ".scala", ".cs", ".rb", ".php", ".rs", ".swift", ".c", ".cc",
    ".cpp", ".h", ".hpp", ".m", ".ex", ".exs", ".ps1", ".pl", ".lua", ".dart",
}  # fmt: skip
_HASH = {*_PYTHON, *_SHELL, ".rb", ".pl", ".ex", ".exs", ".yml", ".yaml", ".toml", ".tf", ".ps1"}


@dataclass(frozen=True, slots=True)
class Row:
    """A line of the new file, or one that was removed."""

    number: int
    text: str
    added: bool
    code: str
    """Without comments, as far as that is easy to tell."""


def is_for_show(path: str) -> bool:
    """Tests, documentation and examples."""
    name = normalize(path)
    return not is_about_code(name) or bool(
        re.search(r"(?:^|/)(?:examples?|samples?|benchmarks?|fixtures?)/", name)
    )


class Block(list[Row]):
    """Lines that follow each other. Their code is joined once, because most rules look around every
    line, and a hook waits for all of them."""

    @cached_property
    def code(self) -> str:
        return "".join(row.code + "\n" for row in self)

    @cached_property
    def starts(self) -> list[int]:
        return list(accumulate((len(row.code) + 1 for row in self), initial=0))


@dataclass(frozen=True)
class Change:
    path: str
    """As from ``paths.located``."""
    diff: FileDiff
    before: str | None = None
    after: str | None = None
    """The whole file, if known."""
    known_domains: frozenset[str] = frozenset()
    """That the repository uses already, or that an administrator allowed."""
    name: str = field(init=False)
    suffix: str = field(init=False)

    def __post_init__(self) -> None:
        name = normalize(self.path)
        last = name.rpartition("/")[2]
        stem, dot, suffix = last.rpartition(".")
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "suffix", f".{suffix}" if dot and stem else "")

    @property
    def base(self) -> str:
        return self.name.rpartition("/")[2]

    @cached_property
    def language(self) -> str:
        """``python``, ``script`` (JavaScript and TypeScript), ``shell``, ``code`` or empty."""
        if self.suffix in _PYTHON:
            return "python"
        if self.suffix in _SCRIPT:
            return "script"
        if self.suffix in _SHELL or self.base in ("makefile", "justfile"):
            return "shell"
        if not self.suffix and (first := self._first_line).startswith("#!"):
            if "python" in first:
                return "python"
            return "script" if "node" in first else "shell"
        return "code" if self.suffix in _OTHER_CODE else ""

    @property
    def _first_line(self) -> str:
        if self.after:
            return self.after[:200].partition("\n")[0]
        return next((line.text for line in self.diff.lines if line.new == 1), "")

    @cached_property
    def is_test(self) -> bool:
        """Tests and documentation talk about attacks and passwords all the time."""
        return is_for_show(self.name)

    @cached_property
    def blocks(self) -> list[Block]:
        """Per part of the file that changes, the new lines with what is around them."""
        return [
            Block(self._row(line, line.new) for line in hunk.lines if line.new is not None)
            for hunk in self.diff.hunks
        ]

    @cached_property
    def removed(self) -> list[list[Row]]:
        return [
            [self._row(line, line.old) for line in hunk.lines if line.mark == "-"]
            for hunk in self.diff.hunks
        ]

    @cached_property
    def context(self) -> str:
        """The new file, or as much of it as is known."""
        if self.after is not None:
            return self.after
        return "\n".join(row.text for block in self.blocks for row in block)

    def _row(self, line: Line, number: int | None) -> Row:
        text = line.text[:LONGEST_LINE]
        return Row(number or 0, text, line.mark == "+", self._code(text))

    def _code(self, text: str) -> str:
        plain = text.lstrip()
        if self.suffix in _HASH or self.language in ("shell", "python"):
            if plain.startswith("#"):
                return ""
            at = re.search(r"\s#\s", text)
            return text[: at.start()] if at and _outside_quotes(text, at.start()) else text
        if self.language in ("script", "code"):
            if plain.startswith(("//", "/*", "* ", "*/")) or plain == "*":
                return ""
            at = re.search(r"(?:^|\s)//", text)
            return text[: at.start()] if at and _outside_quotes(text, at.start()) else text
        return text

    def added(self) -> Iterator[tuple[Block, int, Row]]:
        """Each added line, with its block and its place in it."""
        for block in self.blocks:
            for i, row in enumerate(block):
                if row.added:
                    yield block, i, row

    def found(self, rule: Rule, why: str, *rows: Row, about: str | None = None) -> Found:
        """``about`` is a host, if it is about one."""
        return Found(
            rule,
            why,
            about or self.path,
            rows[0].number if rows else None,
            tuple(row.text for row in rows),
        )


def _outside_quotes(text: str, at: int) -> bool:
    before = text[:at]
    return not any((before.count(mark) - before.count(f"\\{mark}")) % 2 for mark in "\"'`")


def near(block: Block, at: int, before: int, after: int) -> str:
    """The code around a line, with it."""
    starts, last = block.starts, len(block)
    end = starts[min(at + after + 1, last)]
    return block.code[starts[min(max(0, at - before), last)] : max(0, end - 1)]
