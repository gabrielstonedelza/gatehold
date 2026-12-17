"""Usage caps (addendum 01, A5): how much an agent may do in a rolling window.

A cap counts tool calls, the bytes that calls send out, or the distinct tools called. Caps for a
session are counted by the proxy that carries it, exactly. Caps for an agent or for everyone span
proxies, so the server counts them from the events it receives, and tells proxies, through the
snapshot, until when a cap that blocks is exceeded. That reaches them within moments.

Gatehold cannot count cost: MCP messages carry no token counts.
"""

import threading
import time
from collections import Counter, deque
from datetime import datetime

from pydantic import BaseModel

from gatehold.control import CapAction, CapMetric, CapScope


class Cap(BaseModel):
    id: str
    scope: CapScope
    agent_id: str | None = None
    """For one agent only, or for every agent if not set."""
    metric: CapMetric
    window_s: int
    limit: int
    action: CapAction = CapAction.ALERT

    def applies(self, agent_id: str) -> bool:
        return self.agent_id is None or self.agent_id == agent_id

    def describe(self) -> str:
        what = {
            CapMetric.CALLS: f"{self.limit} tool calls",
            CapMetric.BYTES_OUT: f"{self.limit} bytes sent",
            CapMetric.DISTINCT_TOOLS: f"{self.limit} different tools",
        }[self.metric]
        return f"{what} in {_duration(self.window_s)}"


def _duration(seconds: int) -> str:
    if seconds % 3600 == 0:
        hours = seconds // 3600
        return "an hour" if hours == 1 else f"{hours} hours"
    if seconds % 60 == 0:
        minutes = seconds // 60
        return "a minute" if minutes == 1 else f"{minutes} minutes"
    return f"{seconds} seconds"


class Meter:
    """Calls in a rolling window. Thread-safe."""

    def __init__(self, longest_s: int = 86_400) -> None:
        self._calls: deque[tuple[float, int, str]] = deque()
        self._longest = longest_s
        self._lock = threading.Lock()

    def add(self, size: int, tool: str, at: float | None = None) -> None:
        with self._lock:
            self._calls.append((time.time() if at is None else at, size, tool))
            self._forget(self._calls[-1][0])

    def value(
        self,
        metric: CapMetric,
        window_s: int,
        at: float | None = None,
        plus: tuple[int, str] = (0, ""),
    ) -> int:
        """Within the window that ends ``at``, with a call of ``plus`` (size, tool) added."""
        moment = time.time() if at is None else at
        since = moment - window_s
        with self._lock:
            inside = [(size, tool) for ts, size, tool in self._calls if ts > since]
        if plus[1]:
            inside.append(plus)
        if metric is CapMetric.CALLS:
            return len(inside)
        if metric is CapMetric.BYTES_OUT:
            return sum(size for size, _ in inside)
        return len({tool for _, tool in inside})

    def clear_after(self, cap: Cap, at: float | None = None) -> float:
        """When, with no more calls, the cap would no longer be exceeded. A moment from now at
        the earliest."""
        moment = time.time() if at is None else at
        with self._lock:
            inside = [
                (ts, size, tool) for ts, size, tool in self._calls if ts > moment - cap.window_s
            ]
        # Drop the oldest calls until the rest fit. Each call leaves the window when it has
        # been in it for window_s.
        size_left = sum(size for _, size, _ in inside)
        tools = Counter(tool for _, _, tool in inside)
        if self.value(cap.metric, cap.window_s, moment) <= cap.limit:
            return moment + 1
        for index, (ts, size, tool) in enumerate(inside):
            size_left -= size
            tools[tool] -= 1
            if not tools[tool]:
                del tools[tool]
            left = {
                CapMetric.CALLS: len(inside) - index - 1,
                CapMetric.BYTES_OUT: size_left,
                CapMetric.DISTINCT_TOOLS: len(tools),
            }[cap.metric]
            if left <= cap.limit:
                return max(ts + cap.window_s, moment + 1)
        return moment + cap.window_s

    def _forget(self, now: float) -> None:
        while self._calls and self._calls[0][0] <= now - self._longest:
            self._calls.popleft()


class Exceeded(BaseModel):
    """A cap that spans proxies, exceeded until ``until``, as the server counted."""

    cap_id: str
    agent_id: str | None = None
    """The agent that exceeded it, for caps per agent; not set for global caps."""
    until: datetime
