"""Records messages on a background thread, so that recording never delays an agent."""

import queue
import threading
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime

import structlog

from gatehold.events import EventBatch, Ruling, SessionInfo
from gatehold.proxy.conversation import Conversation, Message

log = structlog.get_logger(__name__)

FLUSH_EVENTS = 200
FLUSH_BYTES = 4_000_000
FLUSH_SECONDS = 1.0
IDLE_SECONDS = 10.0
MAX_QUEUED_BYTES = 256_000_000

Sink = Callable[[EventBatch], None]


class _Collector:
    """Builds up the next batch."""

    def __init__(self) -> None:
        self._batch = EventBatch()
        self._sessions: dict[tuple[str, str], SessionInfo] = {}
        self._size = 0

    @property
    def empty(self) -> bool:
        return not self._sessions

    @property
    def full(self) -> bool:
        return len(self._batch.events) >= FLUSH_EVENTS or self._size >= FLUSH_BYTES

    def add(self, new: EventBatch) -> None:
        self._batch.events += new.events
        self._batch.tool_lists += new.tool_lists
        self._batch.signals += new.signals
        for session in new.sessions:
            self._sessions[session.session_id, session.agent_id] = session
        for event in new.events:
            self._size += len(event.args_redacted or "") + len(event.result_redacted or "")
        for tool_list in new.tool_lists:
            self._size += len(tool_list.model_dump_json())

    def finish(self) -> EventBatch:
        self._batch.sessions = list(self._sessions.values())
        return self._batch


class Recorder:
    """``sink`` receives batches of events. It also gets an empty batch now and then while nothing
    is happening, as a chance to retry earlier work."""

    def __init__(self, sink: Sink) -> None:
        self._sink = sink
        self._queue: queue.SimpleQueue[tuple[Conversation, Message | None] | None] = (
            queue.SimpleQueue()
        )
        self._lock = threading.Lock()
        self._queued_bytes = 0
        self._dropped = 0
        self._thread = threading.Thread(target=self._run, name="gatehold-recorder", daemon=True)
        self._thread.start()

    def record(
        self,
        conversation: Conversation,
        raw: bytes,
        *,
        from_agent: bool,
        rulings: Sequence[Ruling] = (),
    ) -> None:
        """Queue a message. If recording cannot keep up, the message is dropped and counted."""
        message = Message(raw, from_agent, datetime.now(UTC), time.perf_counter(), rulings)
        with self._lock:
            if self._queued_bytes + len(raw) > MAX_QUEUED_BYTES:
                self._dropped += 1
                return
            self._queued_bytes += len(raw)
        self._queue.put((conversation, message))

    def end(self, conversation: Conversation) -> None:
        """Note that a conversation is over."""
        conversation.ended_at = datetime.now(UTC)
        self._queue.put((conversation, None))

    def close(self, timeout: float = 10) -> None:
        """Record what is queued, then stop."""
        self._queue.put(None)
        self._thread.join(timeout)
        if self._thread.is_alive():
            log.error("events_lost", reason="recording did not finish before shutdown")

    def _run(self) -> None:
        collector = _Collector()
        deadline = time.monotonic() + IDLE_SECONDS
        while True:
            try:
                item = self._queue.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty:
                self._flush(collector.finish())
                collector, deadline = _Collector(), time.monotonic() + IDLE_SECONDS
                continue
            if item is None:
                self._flush(collector.finish())
                return
            if collector.empty:
                deadline = time.monotonic() + FLUSH_SECONDS
            collector.add(self._observe(*item))
            if collector.full:
                self._flush(collector.finish())
                collector, deadline = _Collector(), time.monotonic() + IDLE_SECONDS

    def _observe(self, conversation: Conversation, message: Message | None) -> EventBatch:
        if message is None:
            return EventBatch(sessions=[conversation.info])
        with self._lock:
            self._queued_bytes -= len(message.raw)
        try:
            return conversation.observe(message)
        except Exception as error:
            # The type only: the message could quote unredacted content.
            log.error("event_lost", error=type(error).__name__)
            return EventBatch()

    def _flush(self, batch: EventBatch) -> None:
        with self._lock:
            dropped, self._dropped = self._dropped, 0
        if dropped:
            log.error("events_lost", count=dropped, reason="recording could not keep up")
        try:
            self._sink(batch)
        except Exception as error:
            log.error("events_lost", count=len(batch.events), error=type(error).__name__)
