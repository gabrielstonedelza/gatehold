"""Tells open consoles what has just happened."""

import asyncio
import threading
from collections import deque
from typing import Any

MAX_SUBSCRIBERS = 100
MAX_WAITING = 1000

Item = tuple[str, dict[str, Any]]


class TooManyError(Exception):
    pass


class Subscription:
    """Belongs to one event loop. Keeps only the newest items if its reader is too slow."""

    def __init__(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._waiting: deque[Item] = deque()
        self._ready = asyncio.Event()
        self._missed = 0

    def _push(self, items: list[Item]) -> None:
        for item in items:
            if len(self._waiting) >= MAX_WAITING:
                self._waiting.popleft()
                self._missed += 1
            self._waiting.append(item)
        self._ready.set()

    def push(self, items: list[Item]) -> None:
        self._loop.call_soon_threadsafe(self._push, items)

    async def next(self, seconds: float) -> list[Item]:
        """What has arrived since the last call. Empty if nothing did within ``seconds``."""
        try:
            async with asyncio.timeout(seconds):
                await self._ready.wait()
        except TimeoutError:
            return []
        self._ready.clear()
        items = list(self._waiting)
        self._waiting.clear()
        if self._missed:
            items.insert(0, ("missed", {"count": self._missed}))
            self._missed = 0
        return items


class Live:
    def __init__(self) -> None:
        self._subscriptions: set[Subscription] = set()
        self._lock = threading.Lock()

    def subscribe(self) -> Subscription:
        subscription = Subscription()
        with self._lock:
            if len(self._subscriptions) >= MAX_SUBSCRIBERS:
                raise TooManyError
            self._subscriptions.add(subscription)
        return subscription

    def unsubscribe(self, subscription: Subscription) -> None:
        with self._lock:
            self._subscriptions.discard(subscription)

    @property
    def watched(self) -> bool:
        return bool(self._subscriptions)

    def publish(self, items: list[Item]) -> None:
        """May be called from any thread."""
        if not items or not self.watched:
            return
        with self._lock:
            subscriptions = list(self._subscriptions)
        for subscription in subscriptions:
            try:
                subscription.push(items)
            except RuntimeError:  # its event loop is gone
                self.unsubscribe(subscription)
