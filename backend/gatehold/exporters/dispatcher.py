"""Sends what is waiting, with one task per exporter, so that none of them holds up another."""

import asyncio
import contextlib
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import structlog
from anyio import to_thread

from gatehold.events import Severity
from gatehold.exporters.formats import Item, test_item, to_json
from gatehold.exporters.senders import DeliveryError, TooLargeError, send
from gatehold.local import LOCKED, is_here
from gatehold.store.exporters import AnyConfig, Exporters
from gatehold.store.models import Exporter, Outgoing, Subject, now
from gatehold.store.outbox import Outbox
from gatehold.store.vault import WrongKeyError

log = structlog.get_logger(__name__)

MAX_ENTRIES = 100
MAX_BYTES = 800_000
"""Of one delivery. Splunk takes 1 MB by default."""
FIRST_PAUSE = 1.0
LONGEST_PAUSE = 300.0
STOP_SECONDS = 3.0
"""How long a delivery may take to finish when its exporter is stopped."""
_RANK = {severity: rank for rank, severity in enumerate(reversed(Severity))}


@dataclass
class State:
    """How an exporter is doing."""

    error: str | None = None
    failing_since: datetime | None = None


@dataclass
class _Running:
    wake: asyncio.Event = field(default_factory=asyncio.Event)
    delivering: bool = False
    stopping: bool = False
    task: asyncio.Task[None] = field(init=False)


def link(subject: Subject, item_id: str, console: str) -> str:
    """Where to see it in the console."""
    if subject is Subject.MESSAGES:
        return f"{console}/activity?open={item_id.removesuffix('.r')}"
    if subject is Subject.CASES:
        return f"{console}/cases/{item_id}"
    if subject is Subject.REGISTER:
        return f"{console}/inventory"
    if subject is Subject.APPROVALS:
        return f"{console}/approvals?open={item_id}"
    return f"{console}/detections?open={item_id}"


def select_items(exporter: Exporter, entry: Outgoing, console: str) -> list[Item]:
    """What this exporter sends of an entry."""
    if entry.subject not in exporter.subjects:
        return []
    items = []
    for item in entry.items:
        data = item["data"]
        severity = data.get("severity")
        if severity and _RANK[Severity(severity)] < _RANK[exporter.min_severity]:
            continue
        if not exporter.include_excerpts:
            data = {name: value for name, value in data.items() if name != "excerpt"}
        items.append(
            {
                "id": item["id"],
                "type": entry.kind,
                "ts": item["ts"],
                "url": link(entry.subject, data["id"], console),
                "data": data,
            }
        )
    return items


class Dispatcher:
    def __init__(
        self,
        exporters: Exporters,
        outbox: Outbox,
        directory: Path,
        console: str,
        *,
        local_only: bool,
    ) -> None:
        self._local_only = local_only
        self._exporters = exporters
        self._directory = directory
        self._console = console
        self._running: dict[str, _Running] = {}
        self._states: dict[str, State] = {}
        self._loop = asyncio.get_running_loop()
        self._lock = asyncio.Lock()
        outbox.listen(self._wake)

    def _wake(self) -> None:
        def wake() -> None:
            for running in self._running.values():
                running.wake.set()

        with contextlib.suppress(RuntimeError):  # the loop is closed
            self._loop.call_soon_threadsafe(wake)

    def state(self, exporter_id: str) -> State:
        return self._states.get(exporter_id, State())

    async def reload(self, changed: str | None = None) -> None:
        """Follow a change to the exporters, of which ``changed`` is the one that did."""
        async with self._lock:
            wanted = {e.id for e in await to_thread.run_sync(self._exporters.all) if e.enabled}
            for exporter_id in [*self._running]:
                if exporter_id not in wanted or exporter_id == changed:
                    await self._stop(self._forget(exporter_id))
            for exporter_id in wanted - self._running.keys():
                self._states.pop(exporter_id, None)
                running = _Running()
                running.task = asyncio.create_task(self._run(exporter_id, running))
                self._running[exporter_id] = running

    def _forget(self, exporter_id: str) -> _Running:
        self._states.pop(exporter_id, None)
        return self._running.pop(exporter_id)

    async def _stop(self, running: _Running) -> None:
        # What was cut off in the middle would be sent again later, so let it finish.
        running.stopping = True
        if running.delivering:
            await asyncio.wait({running.task}, timeout=STOP_SECONDS)
        running.task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await running.task

    async def close(self) -> None:
        async with self._lock:
            running = [self._forget(exporter_id) for exporter_id in [*self._running]]
            await asyncio.gather(*map(self._stop, running))

    async def _send(self, config: AnyConfig, items: list[Item]) -> None:
        # Also checked when an exporter is saved, but this one may be older than the setting.
        if self._local_only and config.computer is not None and not is_here(config.computer):
            raise DeliveryError(LOCKED)
        await send(config, items, self._directory)

    async def test(self, exporter: Exporter) -> str | None:
        """Send one item now. Returns what went wrong, if anything."""
        try:
            config = await to_thread.run_sync(self._exporters.config, exporter)
            await self._send(config, [test_item(self._console)])
        except (DeliveryError, WrongKeyError) as error:
            return str(error)
        return None

    async def _run(self, exporter_id: str, running: _Running) -> None:
        pause, limit = FIRST_PAUSE, MAX_ENTRIES
        while not running.stopping:
            running.wake.clear()
            running.delivering = True
            try:
                exporter = await to_thread.run_sync(self._exporters.get, exporter_id)
                config = await to_thread.run_sync(self._exporters.config, exporter)
                more = await self._deliver(exporter, config, limit)
            except TooLargeError:
                # One entry that is still too large was already given up.
                limit = max(1, limit // 2)
                continue
            except Exception as error:
                if running.stopping:
                    return
                self._failed(exporter_id, error)
                failed = True
            else:
                failed = False
            finally:
                running.delivering = False
            if running.stopping:
                return
            if failed:
                await asyncio.sleep(pause)
                pause = min(pause * 2, LONGEST_PAUSE)
                continue
            self._states.pop(exporter_id, None)
            pause, limit = FIRST_PAUSE, min(limit * 2, MAX_ENTRIES)
            if not more:
                await running.wake.wait()

    def _failed(self, exporter_id: str, error: Exception) -> None:
        known = isinstance(error, DeliveryError | WrongKeyError)
        what = str(error) if known else f"Something went wrong: {type(error).__name__}."
        before = self._states.get(exporter_id)
        self._states[exporter_id] = State(what, before.failing_since if before else now())
        if before is None or before.error != what:
            log.warning("export_failed", exporter=exporter_id, problem=what)

    async def _deliver(self, exporter: Exporter, config: AnyConfig, limit: int) -> bool:
        """Send the next entries. Returns whether there may be more."""
        entries = await to_thread.run_sync(self._exporters.waiting, exporter.position, limit)
        if not entries:
            return False
        lost = (entries[0].id or 0) - exporter.position - 1
        items: list[Item] = []
        size = taken = 0
        for entry in entries:
            new = select_items(exporter, entry, self._console)
            size += sum(len(to_json(item)) for item in new)
            if taken and size > MAX_BYTES:
                break
            items += new
            taken += 1
        if items:
            try:
                await self._send(config, items)
            except TooLargeError:
                if taken > 1:
                    raise
                lost += 1
                items = []
        last = entries[taken - 1].id or 0

        def advance() -> None:
            self._exporters.advance(exporter.id, last, lost=lost, sent=bool(items))

        await to_thread.run_sync(advance)
        if lost:
            log.error("exports_lost", exporter=exporter.id, count=lost)
        return True
