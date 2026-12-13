"""Records messages on a background thread, so that recording never delays an agent."""

import queue
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime

import structlog

from gatehold.events import Event
from gatehold.proxy.conversation import Conversation, Message

log = structlog.get_logger(__name__)

FLUSH_EVENTS = 200
FLUSH_BYTES = 4_000_000
FLUSH_SECONDS = 1.0
IDLE_SECONDS = 10.0
MAX_QUEUED_BYTES = 256_000_000

Sink = Callable[[list[Event]], None]


class Recorder:
    """``sink`` receives batches of events. It also gets an empty batch now and then while nothing
    is happening, as a chance to retry earlier work."""

    def __init__(self, sink: Sink) -> None:
        self._sink = sink
        self._queue: queue.SimpleQueue[tuple[Conversation, Message] | None] = queue.SimpleQueue()
        self._lock = threading.Lock()
        self._queued_bytes = 0
        self._dropped = 0
        self._thread = threading.Thread(target=self._run, name="gatehold-recorder", daemon=True)
        self._thread.start()

    def record(self, conversation: Conversation, raw: bytes, *, from_agent: bool) -> None:
        """Queue a message. If recording cannot keep up, the message is dropped and counted."""
        message = Message(raw, from_agent, datetime.now(UTC), time.perf_counter())
        with self._lock:
            if self._queued_bytes + len(raw) > MAX_QUEUED_BYTES:
                self._dropped += 1
                return
            self._queued_bytes += len(raw)
        self._queue.put((conversation, message))

    def close(self, timeout: float = 10) -> None:
        """Record what is queued, then stop."""
        self._queue.put(None)
        self._thread.join(timeout)
        if self._thread.is_alive():
            log.error("events_lost", reason="recording did not finish before shutdown")

    def _run(self) -> None:
        events: list[Event] = []
        size = 0
        deadline = time.monotonic() + IDLE_SECONDS
        while True:
            try:
                item = self._queue.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty:
                self._flush(events)
                events, size, deadline = [], 0, time.monotonic() + IDLE_SECONDS
                continue
            if item is None:
                self._flush(events)
                return
            conversation, message = item
            if not events:
                deadline = time.monotonic() + FLUSH_SECONDS
            try:
                new = conversation.observe(message)
            except Exception as error:
                # The type only: the message could quote unredacted content.
                log.error("event_lost", error=type(error).__name__)
                new = []
            with self._lock:
                self._queued_bytes -= len(message.raw)
            events += new
            size += sum(len(e.args_redacted or "") + len(e.result_redacted or "") for e in new)
            if len(events) >= FLUSH_EVENTS or size >= FLUSH_BYTES:
                self._flush(events)
                events, size, deadline = [], 0, time.monotonic() + IDLE_SECONDS

    def _flush(self, events: list[Event]) -> None:
        with self._lock:
            dropped, self._dropped = self._dropped, 0
        if dropped:
            log.error("events_lost", count=dropped, reason="recording could not keep up")
        try:
            self._sink(events)
        except Exception as error:
            log.error("events_lost", count=len(events), error=type(error).__name__)
