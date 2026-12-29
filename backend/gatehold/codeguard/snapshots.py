"""What files looked like before a command ran. In memory only: these are whole files."""

from collections import OrderedDict
from threading import Lock
from time import monotonic

KEPT_FOR = 3_600.0
"""Seconds. Commands that run for longer are compared with the last commit."""

type Key = tuple[str, str, str]
"""Agent, session and call."""


class Snapshots:
    def __init__(self, most: int = 64_000_000) -> None:
        """``most`` is how many characters are kept in all. The oldest go first."""
        self._most = most
        self._kept: OrderedDict[Key, tuple[float, int, dict[str, str]]] = OrderedDict()
        self._size = 0
        self._lock = Lock()

    def keep(self, key: Key, files: dict[str, str]) -> None:
        size = sum(map(len, files.values()))
        with self._lock:
            self._drop(key)
            if not files or size > self._most:
                return
            self._kept[key] = (monotonic(), size, files)
            self._size += size
            while self._size > self._most:
                self._drop(next(iter(self._kept)))
            while self._kept and next(iter(self._kept.values()))[0] < monotonic() - KEPT_FOR:
                self._drop(next(iter(self._kept)))

    def take(self, key: Key) -> dict[str, str]:
        with self._lock:
            found = self._drop(key)
            return found[2] if found else {}

    def _drop(self, key: Key) -> tuple[float, int, dict[str, str]] | None:
        found = self._kept.pop(key, None)
        if found:
            self._size -= found[1]
        return found
