"""Which window an agent works in that talks to a remote server.

It connects to Gatehold's server, which can look up who opened a connection on the same computer.
Then the notes are those that ``gatehold wrap`` and the hook of Claude Code write, too. For another
computer, or from inside a container, that cannot be known, and policies that look back then hold
what the agent sends.
"""

import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Collection
from pathlib import Path

import structlog

from gatehold.config import is_loopback
from gatehold.policy.processes import Found, Process, behind, file_name
from gatehold.policy.window import Later, Window

log = structlog.get_logger(__name__)

SAME_CONNECTION_S = 4.0
"""The server closes a connection that is not used for five seconds. After that, the port can belong
to another program."""
MAX_KEPT = 1000


class Windows:
    def __init__(
        self,
        folder: Path,
        key: bytes,
        known: Collection[str] = (),
        heard: Callable[[str, Found], None] = lambda *_: None,
    ) -> None:
        """``heard`` is told of each agent that was looked for."""
        self._agents = known
        self._heard = heard
        self._folder = folder
        self._key = key
        self._lock = threading.Lock()
        self._connections: OrderedDict[int, tuple[float, Later]] = OrderedDict()
        self._open: OrderedDict[str, Window] = OrderedDict()
        self._shared: OrderedDict[tuple[str, ...], Window] = OrderedDict()

    def behind(self, host: str, port: int, to: int, *identity: str) -> Later:
        """``to`` is the port of this server. ``identity`` is all that is known of an agent whose
        window is not."""
        who = (host, *identity)
        moment = time.monotonic()
        with self._lock:
            known = self._connections.pop(port, None) if is_loopback(host) else None
            if known is None or moment - known[0] > SAME_CONNECTION_S:
                known = (moment, Later(lambda: self._look(host, port, to, who), self._key))
            if is_loopback(host):
                self._connections[port] = (moment, known[1])
                _trim(self._connections)
        return known[1]

    def _look(self, host: str, port: int, to: int, who: tuple[str, ...]) -> Window:
        found = Found()
        if is_loopback(host) and port:
            try:
                found = behind(port, to, self._agents)
            except Exception as error:
                log.warning("window_unknown", error=type(error).__name__)
        self._heard("this computer" if is_loopback(host) else host, found)
        if found.window is None:
            return self._unknown(who, found)
        return self._known(found.window, found)

    def _known(self, process: Process, found: Found) -> Window:
        name = file_name(process)
        with self._lock:
            if name not in self._open:
                self._open[name] = Window.open(self._folder, process, self._key, found=found)
            self._open.move_to_end(name)
            _trim(self._open)
            return self._open[name]

    def _unknown(self, who: tuple[str, ...], found: Found) -> Window:
        with self._lock:
            if who not in self._shared:
                self._shared[who] = Window(None, self._key)
            self._shared.move_to_end(who)
            _trim(self._shared)
            window = Window(None, self._key, shared=self._shared[who], unknown=True)
            window.found = found
            return window


def _trim[K, V](kept: OrderedDict[K, V]) -> None:
    if len(kept) > MAX_KEPT:
        kept.popitem(last=False)
