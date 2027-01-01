"""The files on this computer that a call names.

A person who approves ``curl -T notes.txt`` sees the name, not what is in the file. So the approval
also holds what was in it, and does not count once that changed. ``gatehold-hook`` uses this too, so
it only imports small parts of the standard library.
"""

import hashlib
import os
import re
from collections.abc import Iterator
from typing import Any

MAX_FILES = 50
MAX_BYTES = 50_000_000
MAX_WORDS = 2_000
_WORDS = re.compile(r"'[^']*'|\"[^\"]*\"|[^\s'\"|&;()<>]+")


def _texts(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for one in value.values():
            yield from _texts(one)
    elif isinstance(value, list):
        for one in value:
            yield from _texts(one)


def _names(text: str) -> Iterator[str]:
    """What could be a file in a text: all of it, or a word of a command."""
    yield text
    for number, match in enumerate(_WORDS.finditer(text)):
        if number >= MAX_WORDS:
            return
        word = match[0].strip("'\"")
        yield word
        # ``f=@notes.txt``, ``--upload-file=notes.txt``, ``-d@notes.txt``
        for sign in ("@", "="):
            if sign in word:
                yield word.split(sign, 1)[1].lstrip("@")
        if re.match(r"-[a-zA-Z][^-]", word):  # ``-Tnotes.txt``
            yield word[2:]


def _content(path: str) -> str | None:
    try:
        about = os.stat(path)
        if not os.path.isfile(path):
            return None
        if about.st_size > MAX_BYTES:
            return f"{about.st_ino} {about.st_size} {about.st_mtime_ns} {about.st_ctime_ns}"
        with open(path, "rb") as file:
            return hashlib.file_digest(file, "sha256").hexdigest()
    except (OSError, ValueError):
        return None


_FILE_KEY = re.compile(r"path|file|attach", re.IGNORECASE)
_FILE_NAME = re.compile(r"[^\s:]{0,300}[^\s:/.]\.[A-Za-z0-9]{1,8}")


def unseen_files(value: Any, seen: dict[str, str], key: str = "") -> Iterator[str]:
    """Names of files that only the server can see, such as one on another computer."""
    if isinstance(value, dict):
        for name, inner in value.items():
            yield from unseen_files(inner, seen, str(name))
    elif isinstance(value, list):
        for inner in value:
            yield from unseen_files(inner, seen, key)
    elif isinstance(value, str) and _FILE_KEY.search(key) and _FILE_NAME.fullmatch(value):
        name = os.path.basename(value)
        if not any(os.path.basename(path) == name for path in seen):
            yield name


def named_files(arguments: Any, folder: str) -> dict[str, str]:
    """Each file by its path, with a digest of what is in it."""
    found: dict[str, str] = {}
    for text in _texts(arguments):
        for name in _names(text):
            if not name or len(name) > 1_000 or "\n" in name or "\0" in name:
                continue
            path = os.path.join(folder, os.path.expanduser(name.removeprefix("file://")))
            if path not in found and (content := _content(path)) is not None:
                found[path] = content
                if len(found) >= MAX_FILES:
                    return found
    return found
