"""Splits a shell command line into the programs it runs.

Looking at programs and their arguments, and not at the text, keeps
``git commit -m "drop rm -rf /"`` from being mistaken for what it talks about.
"""

import re
import shlex
from pathlib import PurePosixPath

_PREFIXES = {
    "sudo",
    "doas",
    "nohup",
    "time",
    "env",
    "command",
    "exec",
    "nice",
    "then",
    "do",
    "else",
}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
_ASSIGNMENT = re.compile(r"^\w+=")
_SUBSTITUTION = re.compile(r"\$\(([^()]{1,2000})\)|`([^`]{1,2000})`")

SUBSTITUTED = "__SUBSTITUTED__"
"""Stands for the output of another command, ``$(...)``, in the arguments of this one."""

Command = tuple[str, list[str]]
"""A program's name without its directory, and its arguments."""


def _tokens(text: str) -> list[str]:
    lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|\n()")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        return list(lexer)
    except ValueError:  # unbalanced quotes
        return text.split()


def _is_operator(token: str) -> bool:
    return bool(token) and all(c in ";&|\n()" for c in token)


def substitutions(text: str) -> list[str]:
    """The commands whose output is used as arguments."""
    return [match[1] or match[2] for match in _SUBSTITUTION.finditer(text)]


def split(text: str, depth: int = 3) -> list[list[Command]]:
    """The pipelines in a command line, each a list of commands joined by ``|``."""
    if len(text) > 50_000:
        text = text[:50_000]
    pipelines: list[list[Command]] = [[]]
    current: list[str] = []

    def finish() -> None:
        # ``env`` alone is a command of its own.
        while len(current) > 1 and (
            PurePosixPath(current[0]).name in _PREFIXES or _ASSIGNMENT.match(current[0])
        ):
            current.pop(0)
            while current and current[0].startswith("-"):
                current.pop(0)
        if current:
            name, arguments = PurePosixPath(current[0]).name, current[1:]
            pipelines[-1].append((name, arguments))
            if name in _SHELLS and depth and "-c" in arguments[:-1]:
                script = arguments[arguments.index("-c") + 1]
                pipelines.extend(split(script, depth - 1))
                pipelines.append([])
        current.clear()

    for token in _tokens(_SUBSTITUTION.sub(SUBSTITUTED, text)):
        if _is_operator(token):
            finish()
            if token.strip() != "|" and token.strip() != "|&":
                pipelines.append([])
        else:
            current.append(token)
    finish()
    if depth:
        for inner in substitutions(text):
            pipelines.extend(split(inner, depth - 1))
    return [pipeline for pipeline in pipelines if pipeline]
