"""Event store: Parquet files partitioned by ``date/agent``, queried with DuckDB."""

from collections.abc import Sequence
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from uuid import uuid4

import duckdb
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from gatehold.store.models import Decision, new_id


class Direction(StrEnum):
    REQUEST = "request"
    RESPONSE = "response"


class Event(BaseModel):
    """One MCP message. Callers must redact secrets before building an Event (spec section 11)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(default_factory=new_id)
    ts: AwareDatetime
    session_id: str
    # Becomes a directory name, so it must not be able to leave the events directory.
    agent_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    server_id: str
    tool_name: str | None = None
    direction: Direction
    method: str
    args_redacted: str | None = None
    result_redacted: str | None = None
    bytes_in: int = 0
    bytes_out: int = 0
    latency_ms: float | None = None
    policy_decision: Decision = Decision.ALLOW
    sensitivity_tags: list[str] = []


_COLUMNS = {
    "id": "VARCHAR",
    "ts": "TIMESTAMP",  # UTC
    "session_id": "VARCHAR",
    "agent_id": "VARCHAR",
    "server_id": "VARCHAR",
    "tool_name": "VARCHAR",
    "direction": "VARCHAR",
    "method": "VARCHAR",
    "args_redacted": "VARCHAR",
    "result_redacted": "VARCHAR",
    "bytes_in": "BIGINT",
    "bytes_out": "BIGINT",
    "latency_ms": "DOUBLE",
    "policy_decision": "VARCHAR",
    "sensitivity_tags": "VARCHAR[]",
}


def _connect() -> duckdb.DuckDBPyConnection:
    # Never let DuckDB fetch extensions: Gatehold makes no network calls of its own.
    return duckdb.connect(
        config={"autoinstall_known_extensions": "false", "autoload_known_extensions": "false"}
    )


class EventStore:
    def __init__(self, root: Path) -> None:
        self._root = root
        root.mkdir(mode=0o700, parents=True, exist_ok=True)

    def write(self, events: Sequence[Event]) -> None:
        """Persist a batch as one new file per date and agent."""
        partitions: dict[tuple[str, str], list[Event]] = {}
        for event in events:
            key = (event.ts.astimezone(UTC).date().isoformat(), event.agent_id)
            partitions.setdefault(key, []).append(event)
        for (date, agent), batch in partitions.items():
            self._write_file(self._root / f"date={date}" / f"agent={agent}", batch)

    def _write_file(self, directory: Path, events: list[Event]) -> None:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        name = uuid4().hex
        temporary = directory / f"{name}.tmp"
        columns = ", ".join(f"{column} {kind}" for column, kind in _COLUMNS.items())
        placeholders = ", ".join("?" for _ in _COLUMNS)
        try:
            with _connect() as db:
                db.execute(f"CREATE TABLE batch ({columns})")
                db.executemany(
                    f"INSERT INTO batch VALUES ({placeholders})",  # noqa: S608 (constants only)
                    [self._row(event) for event in events],
                )
                db.table("batch").write_parquet(str(temporary), compression="zstd")
            # Rename last, so readers never see a half-written file.
            temporary.rename(directory / f"{name}.parquet")
        finally:
            temporary.unlink(missing_ok=True)

    @staticmethod
    def _row(event: Event) -> list[object]:
        row = event.model_dump()
        row["ts"] = event.ts.astimezone(UTC).replace(tzinfo=None)
        return [row[column] for column in _COLUMNS]

    def recent(self, limit: int = 100) -> list[Event]:
        """The newest events, newest first."""
        files = [str(path) for path in self._root.glob("date=*/agent=*/*.parquet")]
        if not files:
            return []
        with _connect() as db:
            rows = db.execute(
                f"SELECT {', '.join(_COLUMNS)} "  # noqa: S608 (constants only)
                "FROM read_parquet(?, hive_partitioning = false) ORDER BY ts DESC LIMIT ?",
                [files, limit],
            ).fetchall()
        return [self._event(row) for row in rows]

    @staticmethod
    def _event(row: tuple[object, ...]) -> Event:
        values = dict(zip(_COLUMNS, row, strict=True))
        ts = values["ts"]
        assert isinstance(ts, datetime)  # noqa: S101 (narrows the column type)
        values["ts"] = ts.replace(tzinfo=UTC)
        return Event.model_validate(values)

    def check(self) -> None:
        """Raise if events cannot currently be written or queried."""
        probe = self._root / f".probe-{uuid4().hex}"
        probe.touch()
        probe.unlink()
        with _connect() as db:
            db.execute("SELECT 1")
