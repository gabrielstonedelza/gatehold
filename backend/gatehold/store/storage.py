"""Whether what happens can be saved. Something that watches agents must not go blind in silence."""

import os
import shutil
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Literal
from uuid import uuid4

import structlog
from sqlalchemy.exc import (
    DatabaseError,
    DataError,
    IntegrityError,
    NotSupportedError,
    ProgrammingError,
)

log = structlog.get_logger(__name__)

State = Literal["ok", "low", "error"]

LOW_BYTES = 1_000_000_000
FULL_BYTES = 50_000_000
PROBE_BYTES = 1_000_000


def is_storage_problem(error: DatabaseError) -> bool:
    """Not one of what was to be written, such as a row that exists already."""
    return not isinstance(error, IntegrityError | DataError | ProgrammingError | NotSupportedError)


class Storage:
    """``error``: saving failed and has not worked since, or there is no room left. ``low``: there
    soon will be none. ``changed`` is called when this becomes something else."""

    def __init__(self, directory: Path, changed: Callable[[], None] = lambda: None) -> None:
        self._directory = directory
        self._changed = changed
        self._lock = threading.Lock()
        self._failing = False
        self._told: State = "ok"

    @property
    def failing(self) -> bool:
        return self._failing

    @property
    def state(self) -> State:
        if self._failing:
            return "error"
        try:
            total, _, free = shutil.disk_usage(self._directory)
        except OSError:
            return "error"
        # On a small disk, a share of it.
        if free < min(FULL_BYTES, total / 100):
            return "error"
        return "low" if free < min(LOW_BYTES, total / 10) else "ok"

    def failed(self, error: Exception) -> None:
        if not self._failing:
            # The type only: the message can quote what was to be saved.
            log.error("saving_failed", error=type(error).__name__)
        self._failing = True
        self.tell()

    def recovered(self) -> None:
        self._failing = False
        self.tell()

    def probe(self) -> None:
        """Raises ``OSError`` unless there is room for more than what a file has to spare."""
        path = self._directory / f".probe-{uuid4().hex}"
        try:
            with path.open("wb") as file:
                file.write(bytes(PROBE_BYTES))
                file.flush()
                os.fsync(file.fileno())
        finally:
            path.unlink(missing_ok=True)

    def tell(self) -> None:
        """Say so if the state is another one than the last time."""
        with self._lock:
            state, before = self.state, self._told
            self._told = state
        if state != before:
            log.log(20 if state == "ok" else 40, "storage", state=state, before=before)
            self._changed()
