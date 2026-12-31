"""Which window an agent works in that talks to a remote server.

It connects to Gatehold's server, which can look up who opened a connection on the same computer.
Then the notes are those that ``gatehold wrap`` and the hook of Claude Code write, too. For another
computer, or from inside a container, that cannot be known.
"""

import threading
import time
from collections import OrderedDict
from pathlib import Path

import structlog

from gatehold.config import is_loopback
from gatehold.policy.processes import Process, file_name, window_behind
from gatehold.policy.window import Later, Window

log = structlog.get_logger(__name__)

SAME_CONNECTION_S = 4.0
"""The server closes a connection that is not used for five seconds. After that, the port can belong
to another program."""
MAX_KEPT = 1000


class Windows:
    def __init__(self, folder: Path, key: bytes) -> None:
        self._folder = folder
        self._key = key
        self._lock = threading.Lock()
        self._connections: OrderedDict[int, tuple[float, Later]] = OrderedDict()
        self._open: OrderedDict[str, Window] = OrderedDict()
        self._shared: OrderedDict[tuple[str, ...], Window] = OrderedDict()

    def behind(self, host: str, port: int, *identity: str) -> Later:
        """``identity`` is all that is known of an agent whose window is not."""
        who = (host, *identity)
        moment = time.monotonic()
        with self._lock:
            known = self._connections.pop(port, None) if is_loopback(host) else None
            if known is None or moment - known[0] > SAME_CONNECTION_S:
                known = (moment, Later(lambda: self._look(host, port, who), self._key))
            if is_loopback(host):
                self._connections[port] = (moment, known[1])
                _trim(self._connections)
        return known[1]

    def _look(self, host: str, port: int, who: tuple[str, ...]) -> Window:
        process = None
        if is_loopback(host) and port:
            try:
                process = window_behind(port)
            except Exception as error:
                log.warning("window_unknown", error=type(error).__name__)
        return self._unknown(who) if process is None else self._known(process)

    def _known(self, process: Process) -> Window:
        name = file_name(process)
        with self._lock:
            if name not in self._open:
                self._open[name] = Window.open(self._folder, process, self._key)
            self._open.move_to_end(name)
            _trim(self._open)
            return self._open[name]

    def _unknown(self, who: tuple[str, ...]) -> Window:
        with self._lock:
            if who not in self._shared:
                self._shared[who] = Window(None, self._key)
            self._shared.move_to_end(who)
            _trim(self._shared)
            return Window(None, self._key, shared=self._shared[who])


def _trim[K, V](kept: OrderedDict[K, V]) -> None:
    if len(kept) > MAX_KEPT:
        kept.popitem(last=False)
