"""Event store: Parquet files partitioned by ``date/agent``, queried with DuckDB.

Every batch becomes a new file, so maintenance regularly merges small files and deletes old days.
A batch can arrive twice, so queries and merges drop events with an id already seen.
"""

import contextlib
import shutil
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

import duckdb

from gatehold.events import Decision, Direction, Event, answer_id, new_id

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
    "profile_decision": "VARCHAR",
    "matched_rule_id": "VARCHAR",
    "grant_id": "VARCHAR",
    "approval_request_id": "VARCHAR",
    "quarantine_action": "VARCHAR",
    "cap_triggered": "VARCHAR",
    "quarantine_hash": "VARCHAR",
}
# Every column, even when all the files read were written before it was added: those read it
# as empty. ``union_by_name`` alone only fills columns that some of the files have.
_EMPTY = ", ".join(f"NULL::{kind} AS {column}" for column, kind in _COLUMNS.items())
_FILES = (
    "(SELECT * FROM read_parquet(?, hive_partitioning = false, union_by_name = true) "  # noqa: S608
    f"UNION ALL BY NAME SELECT {_EMPTY} WHERE false)"
)
_SELECT = f"SELECT DISTINCT ON (id) {', '.join(_COLUMNS)} FROM {_FILES}"  # noqa: S608

MERGE_MIN_FILES = 20
MERGE_MAX_BYTES = 16 * 1024 * 1024
MERGE_MIN_AGE = 600  # seconds


_Place = tuple[str, str]
"""The date and the agent of a partition."""


def _place(ts: datetime, agent_id: str) -> _Place:
    return ts.astimezone(UTC).date().isoformat(), agent_id


def _connect() -> duckdb.DuckDBPyConnection:
    # Never let DuckDB fetch extensions: Gatehold makes no network calls of its own.
    return duckdb.connect(
        config={"autoinstall_known_extensions": "false", "autoload_known_extensions": "false"}
    )


@dataclass(frozen=True)
class ToolUsage:
    server_id: str
    tool: str
    calls: int
    denied: int
    """By the profile, whether or not that was enforced."""
    tags: list[str]
    samples: list[str]
    """Redacted arguments, JSON text that may be cut off."""


@dataclass(frozen=True)
class CallQuery:
    total: int
    found: list[tuple[str, datetime, str]]
    """The newest of them, for ``EventStore.load``."""
    groups: list[tuple[str, int]]


@dataclass(frozen=True)
class Tally:
    """How many calls had all of this in common."""

    agent_id: str
    session_id: str
    server_id: str
    tool_name: str | None
    decision: Decision
    profile: str | None
    """What the agent's profile said."""
    cap: bool
    """Whether they went over a usage cap."""
    approval: bool
    """Whether a person was asked."""
    tool_unapproved: bool
    policy: str | None
    """The one that blocked them."""
    calls: int
    last: datetime


def summary(event: Event) -> dict[str, Any]:
    """An event without its content, which can be long."""
    return event.model_dump(mode="json", exclude={"args_redacted", "result_redacted"})


class EventStore:
    def __init__(self, root: Path) -> None:
        self._root = root
        # Keeps maintenance from deleting files that a query has listed but not yet read, or a
        # directory that is being written to.
        self._lock = threading.Lock()
        self._reader: duckdb.DuckDBPyConnection | None = None
        root.mkdir(mode=0o700, parents=True, exist_ok=True)

    @contextlib.contextmanager
    def _reading(self) -> Iterator[duckdb.DuckDBPyConnection]:
        """Holds the lock, with a connection that is kept, because opening one takes longer than
        many queries. Only for queries: what writes has a connection of its own.

        One at a time: DuckDB already uses every core for a query, and has all its files open."""
        with self._lock:
            if self._reader is None:
                self._reader = _connect()
            try:
                with self._reader.cursor() as db:
                    yield db
            except (duckdb.FatalException, duckdb.InternalException):
                self._reader = None  # DuckDB refuses to go on with it
                raise

    def write(self, events: Sequence[Event], batch_id: str | None = None) -> None:
        """Persist a batch as one file per date and agent. Repeating a ``batch_id`` replaces its
        files instead of adding to them."""
        partitions: dict[tuple[str, str], list[Event]] = {}
        for event in events:
            partitions.setdefault(_place(event.ts, event.agent_id), []).append(event)
        name = batch_id or new_id()
        for (day, agent), batch in partitions.items():
            self._write_file(
                self._root / f"date={day}" / f"agent={agent}" / f"{name}.parquet", batch
            )

    def _write_file(self, path: Path, events: list[Event]) -> None:
        columns = ", ".join(f"{column} {kind}" for column, kind in _COLUMNS.items())
        placeholders = ", ".join("?" for _ in _COLUMNS)
        with _connect() as db:
            db.execute(f"CREATE TABLE batch ({columns})")
            db.executemany(
                f"INSERT INTO batch VALUES ({placeholders})",  # noqa: S608 (constants only)
                [self._row(event) for event in events],
            )
            with self._lock:
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                self._save(db.table("batch"), path)

    @staticmethod
    def _save(rows: duckdb.DuckDBPyRelation, path: Path) -> None:
        # Renamed last, so readers never see a half-written file.
        temporary = path.with_name(f"{uuid4().hex}.tmp")
        try:
            rows.write_parquet(str(temporary), compression="zstd")
            temporary.rename(path)
        finally:
            temporary.unlink(missing_ok=True)

    @staticmethod
    def _row(event: Event) -> list[object]:
        row = event.model_dump()
        row["ts"] = event.ts.astimezone(UTC).replace(tzinfo=None)
        return [row[column] for column in _COLUMNS]

    def recent(self, limit: int = 100) -> list[Event]:
        """The newest events, newest first."""
        events: list[Event] = []
        with self._reading() as db:
            for day in sorted(self._root.glob("date=*"), reverse=True):
                files = [str(path) for path in day.glob("agent=*/*.parquet")]
                if files:
                    rows = db.execute(
                        f"SELECT * FROM ({_SELECT}) ORDER BY ts DESC, id LIMIT ?",  # noqa: S608
                        [files, limit - len(events)],
                    ).fetchall()
                    events += [self._event(row) for row in rows]
                if len(events) >= limit:
                    break
        return events

    def search(
        self,
        *,
        limit: int,
        since: datetime | None = None,
        method: str | None = None,
        direction: Direction | None = None,
        decision: Decision | None = None,
        agent_id: str | None = None,
        session_id: str | None = None,
        server_id: str | None = None,
        tool_name: str | None = None,
        event_id: str | None = None,
        before: tuple[datetime, str] | None = None,
    ) -> list[tuple[str, datetime, str]]:
        """The ids, times and agents of matching events, newest first. ``load`` gets the rest.
        ``before`` is the time and id of an event, to continue after it."""
        wanted = {
            "method": method,
            "direction": direction,
            "policy_decision": decision,
            "agent_id": agent_id,
            "session_id": session_id,
            "server_id": server_id,
            "tool_name": tool_name,
            "id": event_id,
        }
        tests: list[tuple[str, list[object]]] = [
            (f"{column} = ?", [value]) for column, value in wanted.items() if value is not None
        ]
        if since is not None:
            tests.append(("ts >= ?", [since.astimezone(UTC).replace(tzinfo=None)]))
        last_day = "9999"
        if before is not None:
            ts = before[0].astimezone(UTC)
            last_day = ts.date().isoformat()
            at = ts.replace(tzinfo=None)
            tests.append(("(ts < ? OR (ts = ? AND id > ?))", [at, at, before[1]]))
        where = " AND ".join(test for test, _ in tests) or "true"
        first_day = since.astimezone(UTC).date().isoformat() if since else ""
        found: list[tuple[str, datetime, str]] = []
        with self._reading() as db:
            for day in sorted(self._root.glob("date=*"), reverse=True):
                if day.name.removeprefix("date=") < first_day or len(found) >= limit:
                    break
                if day.name.removeprefix("date=") > last_day:
                    continue
                files = [str(path) for path in day.glob("agent=*/*.parquet")]
                if files:
                    rows = db.execute(
                        "SELECT DISTINCT id, ts, agent_id "  # noqa: S608 (constants only)
                        f"FROM {_FILES} "
                        f"WHERE {where} ORDER BY ts DESC, id LIMIT ?",
                        [files, *(v for _, values in tests for v in values), limit - len(found)],
                    ).fetchall()
                    found += [(i, ts.replace(tzinfo=UTC), agent) for i, ts, agent in rows]
        return found

    def count_calls(self, since: datetime) -> dict[tuple[str, Decision, int], int]:
        """Tool calls by agent, by the decision, and by full hours after ``since``."""
        counts: dict[tuple[str, Decision, int], int] = {}
        first = since.astimezone(UTC)
        with self._reading() as db:
            files = [
                str(path)
                for day in self._root.glob("date=*")
                if day.name.removeprefix("date=") >= first.date().isoformat()
                for path in day.glob("agent=*/*.parquet")
            ]
            if not files:
                return counts
            rows = db.execute(
                "SELECT agent_id, policy_decision, date_diff('second', ?, ts) // 3600, "  # noqa: S608
                "count(DISTINCT id) "
                f"FROM {_FILES} "
                "WHERE ts >= ? AND method = 'tools/call' AND direction = 'request' "
                "GROUP BY ALL",
                [first.replace(tzinfo=None), files, first.replace(tzinfo=None)],
            ).fetchall()
        for agent_id, decision, hour, number in rows:
            counts[agent_id, Decision(decision), hour] = number
        return counts

    def tally(self, since: datetime, until: datetime) -> list[Tally]:
        """Tool calls from ``since`` until before ``until``, counted by all that they share."""
        first, last = (moment.astimezone(UTC) for moment in (since, until))
        with self._reading() as db:
            files = [
                str(path)
                for day in self._root.glob("date=*")
                if first.date().isoformat()
                <= day.name.removeprefix("date=")
                <= last.date().isoformat()
                for path in day.glob("agent=*/*.parquet")
            ]
            if not files:
                return []
            rows = db.execute(
                "SELECT agent_id, session_id, server_id, tool_name, policy_decision, "  # noqa: S608
                "profile_decision, cap_triggered IS NOT NULL, approval_request_id IS NOT NULL, "
                "len(list_filter(sensitivity_tags, lambda tag: starts_with(tag, 'tool:'))) > 0, "
                "list_filter(sensitivity_tags, lambda tag: starts_with(tag, 'policy:'))[1], "
                "count(DISTINCT id), max(ts) "
                f"FROM {_FILES} "
                "WHERE ts >= ? AND ts < ? AND method = 'tools/call' AND direction = 'request' "
                "GROUP BY ALL",
                [files, first.replace(tzinfo=None), last.replace(tzinfo=None)],
            ).fetchall()
        return [
            Tally(
                agent_id=agent,
                session_id=session,
                server_id=server,
                tool_name=tool,
                decision=Decision(decision),
                profile=profile,
                cap=bool(cap),
                approval=bool(approval),
                tool_unapproved=bool(unapproved),
                policy=policy.removeprefix("policy:") if policy else None,
                calls=number,
                last=moment.replace(tzinfo=UTC),
            )
            for (
                agent,
                session,
                server,
                tool,
                decision,
                profile,
                cap,
                approval,
                unapproved,
                policy,
                number,
                moment,
            ) in rows
        ]

    def count_denials(self, since: datetime) -> dict[str, int]:
        """Tool calls that agents' profiles denied, by agent, since then."""
        first = since.astimezone(UTC)
        with self._reading() as db:
            files = [
                str(path)
                for day in self._root.glob("date=*")
                if day.name.removeprefix("date=") >= first.date().isoformat()
                for path in day.glob("agent=*/*.parquet")
            ]
            if not files:
                return {}
            rows = db.execute(
                "SELECT agent_id, count(DISTINCT id) "  # noqa: S608
                f"FROM {_FILES} "
                "WHERE ts >= ? AND method = 'tools/call' AND direction = 'request' "
                "AND profile_decision = 'deny' AND policy_decision <> 'allow' "
                "GROUP BY ALL",
                [files, first.replace(tzinfo=None)],
            ).fetchall()
        return {agent_id: number for agent_id, number in rows}

    def tool_usage(self, agent_id: str, since: datetime, samples: int = 3) -> list[ToolUsage]:
        """What one agent called since then, by server and tool, with a few redacted arguments."""
        first = since.astimezone(UTC)
        with self._reading() as db:
            files = [
                str(path)
                for day in self._root.glob("date=*")
                if day.name.removeprefix("date=") >= first.date().isoformat()
                for path in day.glob(f"agent={agent_id}/*.parquet")
            ]
            if not files:
                return []
            rows = db.execute(
                "SELECT server_id, tool_name, count(DISTINCT id), "  # noqa: S608
                "count(DISTINCT id) FILTER (WHERE profile_decision = 'deny'), "
                "list_sort(list_distinct(flatten(list(sensitivity_tags)))), "
                "list(DISTINCT args_redacted)[1:?] "
                f"FROM {_FILES} "
                "WHERE ts >= ? AND agent_id = ? AND method = 'tools/call' "
                "AND direction = 'request' AND tool_name IS NOT NULL "
                "GROUP BY ALL ORDER BY ALL",
                [samples, files, first.replace(tzinfo=None), agent_id],
            ).fetchall()
        return [
            ToolUsage(
                server_id, tool, calls, denied, list(tags or []), [a for a in args or [] if a]
            )
            for server_id, tool, calls, denied, tags, args in rows
        ]

    def query_calls(
        self,
        *,
        limit: int,
        since: datetime | None = None,
        until: datetime | None = None,
        agent_ids: Sequence[str] | None = None,
        server_ids: Sequence[str] | None = None,
        tool: str = "",
        text: str = "",
        tag: str = "",
        decision: Decision | None = None,
        group: Literal["agent", "server", "tool", "day", "decision"] | None = None,
    ) -> CallQuery:
        """Tool calls that match everything given. ``tool`` and ``text`` may be anywhere in the name
        and the content. ``tag`` is how a tag begins. The last two also look at the answer."""
        tests = ["method = 'tools/call'", "direction = 'request'"]
        values: list[object] = []

        def test(sql: str, *given: object) -> None:
            tests.append(sql)
            values.extend(given)

        if since is not None:
            test("ts >= ?", since.astimezone(UTC).replace(tzinfo=None))
        if until is not None:
            test("ts < ?", until.astimezone(UTC).replace(tzinfo=None))
        if agent_ids is not None:
            test("list_contains(?, agent_id)", list(agent_ids))
        if server_ids is not None:
            test("list_contains(?, server_id)", list(server_ids))
        if tool:
            test("contains(lower(coalesce(tool_name, '')), lower(?))", tool)
        if decision is not None:
            test("policy_decision = ?", decision.value)
        content = "contains(lower(coalesce({}, '')), lower(?))"
        tagged = "contains(',' || array_to_string(sensitivity_tags, ','), ',' || ?)"
        answered = (
            "id IN (SELECT left(id, -2) FROM files WHERE direction = 'response' "
            "AND id LIKE '%.r' AND {})"
        )
        if text:
            here, there = content.format("args_redacted"), content.format("result_redacted")
            test(f"({here} OR {answered.format(there)})", text, text)
        if tag:
            test(f"({tagged} OR {answered.format(tagged)})", tag, tag)
        groups = {
            "agent": "agent_id",
            "server": "server_id",
            "tool": "coalesce(tool_name, '')",
            "day": "strftime(ts, '%Y-%m-%d')",
            "decision": "policy_decision",
        }
        first = since.astimezone(UTC).date().isoformat() if since else ""
        last = until.astimezone(UTC).date().isoformat() if until else "9999"
        with self._reading() as db:
            files = [
                str(path)
                for day in self._root.glob("date=*")
                if first <= day.name.removeprefix("date=") <= last
                for path in day.glob("agent=*/*.parquet")
            ]
            if not files:
                return CallQuery(0, [], [])
            found = (
                f"WITH files AS (SELECT * FROM {_FILES}), "  # noqa: S608
                f"found AS (SELECT DISTINCT ON (id) * FROM files WHERE {' AND '.join(tests)}) "
            )
            (total,) = db.execute(
                f"{found} SELECT count(*) FROM found",  # noqa: S608
                [files, *values],
            ).fetchall()
            rows = db.execute(
                f"{found} SELECT id, ts, agent_id FROM found ORDER BY ts DESC, id LIMIT ?",  # noqa: S608
                [files, *values, limit],
            ).fetchall()
            counted = (
                db.execute(
                    f"{found} SELECT {groups[group]} AS name, count(*) AS number FROM found "  # noqa: S608
                    f"GROUP BY name ORDER BY {'name' if group == 'day' else 'number DESC, name'} "
                    "LIMIT 100",
                    [files, *values],
                ).fetchall()
                if group
                else []
            )
        return CallQuery(
            total[0],
            [(i, ts.replace(tzinfo=UTC), agent) for i, ts, agent in rows],
            [(str(name), number) for name, number in counted],
        )

    def calls(self, found: Sequence[tuple[str, datetime, str]]) -> list[tuple[Event, Event | None]]:
        """The requests that ``search`` found, in the same order, each with its answer if there is
        one. The same as ``load`` and ``answers``, in one query."""
        wanted = self._request_places(found)
        for place, ids in self._answer_places(found).items():
            wanted[place] = wanted.get(place, set()) | ids
        stored = self._fetch(wanted)
        requests = self._requests(stored, found)
        answers = self._answers(stored, requests)
        return [(request, answers.get(request.id)) for request in requests]

    def answers(self, requests: Sequence[Event]) -> dict[str, Event]:
        """The answers to requests, as far as there are any, by the id of the request."""
        places = self._answer_places([(r.id, r.ts, r.agent_id) for r in requests])
        return self._answers(self._fetch(places), requests)

    def load(self, found: Sequence[tuple[str, datetime, str]]) -> list[Event]:
        """The events that ``search`` found, in the same order."""
        return self._requests(self._fetch(self._request_places(found)), found)

    def find(
        self, ids: Sequence[str], agent_id: str, first: datetime, last: datetime
    ) -> list[Event]:
        """An agent's events by id, oldest first. Any that are past retention are left out."""
        wanted = {place: set(ids) for place in self._places(agent_id, first, last)}
        events = self._pick(self._fetch(wanted), wanted)
        return sorted(events.values(), key=lambda event: (event.ts, event.id))

    @staticmethod
    def _places(agent_id: str, first: datetime, last: datetime) -> list[_Place]:
        start = first.astimezone(UTC)
        days = (last.astimezone(UTC).date() - start.date()).days
        return [_place(start + timedelta(days=n), agent_id) for n in range(days + 1)]

    @staticmethod
    def _request_places(found: Sequence[tuple[str, datetime, str]]) -> dict[_Place, set[str]]:
        wanted: dict[_Place, set[str]] = {}
        for event_id, ts, agent_id in found:
            wanted.setdefault(_place(ts, agent_id), set()).add(event_id)
        return wanted

    @classmethod
    def _answer_places(
        cls, requests: Sequence[tuple[str, datetime, str]]
    ) -> dict[_Place, set[str]]:
        by_agent: dict[str, list[tuple[str, datetime]]] = {}
        for event_id, ts, agent_id in requests:
            by_agent.setdefault(agent_id, []).append((event_id, ts))
        wanted: dict[_Place, set[str]] = {}
        for agent_id, mine in by_agent.items():
            ids = {answer_id(event_id) for event_id, _ in mine}
            times = [ts for _, ts in mine]
            for place in cls._places(agent_id, min(times), max(times) + timedelta(hours=1)):
                wanted[place] = ids
        return wanted

    def _fetch(self, wanted: Mapping[_Place, set[str]]) -> dict[tuple[_Place, str], Event]:
        """Events by partition and id. One query, however many partitions there are. An id counts
        only together with its partition: another agent may have used the same one."""
        ids = sorted(set().union(*wanted.values()))
        if not ids:
            return {}
        with self._reading() as db:
            files = [
                str(path)
                for day, agent_id in wanted
                for path in (self._root / f"date={day}" / f"agent={agent_id}").glob("*.parquet")
            ]
            if not files:
                return {}
            rows = db.execute(
                "SELECT DISTINCT ON (id, agent_id, ts::DATE) "  # noqa: S608 (constants only)
                f"{', '.join(_COLUMNS)} FROM {_FILES} WHERE id IN (SELECT unnest(?))",
                [files, ids],
            ).fetchall()
        events = map(self._event, rows)
        return {(_place(event.ts, event.agent_id), event.id): event for event in events}

    @staticmethod
    def _pick(
        stored: Mapping[tuple[_Place, str], Event], wanted: Mapping[_Place, set[str]]
    ) -> dict[str, Event]:
        return {
            event_id: stored[place, event_id]
            for place, ids in wanted.items()
            for event_id in ids
            if (place, event_id) in stored
        }

    @classmethod
    def _requests(
        cls,
        stored: Mapping[tuple[_Place, str], Event],
        found: Sequence[tuple[str, datetime, str]],
    ) -> list[Event]:
        events = cls._pick(stored, cls._request_places(found))
        return [events[event_id] for event_id, _, _ in found if event_id in events]

    @classmethod
    def _answers(
        cls, stored: Mapping[tuple[_Place, str], Event], requests: Sequence[Event]
    ) -> dict[str, Event]:
        places = cls._answer_places([(r.id, r.ts, r.agent_id) for r in requests])
        events = cls._pick(stored, places)
        return {r.id: events[answer_id(r.id)] for r in requests if answer_id(r.id) in events}

    @staticmethod
    def _event(row: tuple[object, ...]) -> Event:
        values = dict(zip(_COLUMNS, row, strict=True))
        ts = values["ts"]
        assert isinstance(ts, datetime)  # noqa: S101 (narrows the column type)
        values["ts"] = ts.replace(tzinfo=UTC)
        return Event.model_validate(values)

    def maintain(self, retention_days: int) -> None:
        """Delete days past retention, and merge small files."""
        oldest = datetime.now(UTC).date() - timedelta(days=retention_days)
        for day in self._root.glob("date=*"):
            if date.fromisoformat(day.name.removeprefix("date=")) < oldest:
                with self._lock:
                    shutil.rmtree(day)
            else:
                for directory in day.glob("agent=*"):
                    self._merge(directory)

    def _merge(self, directory: Path) -> None:
        # Recent files are left alone, because their batch may still be sent again.
        settled = time.time() - MERGE_MIN_AGE
        files = [
            path
            for path in directory.glob("*.parquet")
            if path.stat().st_size < MERGE_MAX_BYTES and path.stat().st_mtime < settled
        ]
        if len(files) < MERGE_MIN_FILES:
            return
        with self._lock, _connect() as db:
            rows = db.sql(_SELECT, params=[[str(path) for path in files]])
            # If this stops before every file is deleted, the copies are ignored by queries.
            self._save(rows, directory / f"{new_id()}.parquet")
            for path in files:
                path.unlink()

    def usage(self) -> tuple[int, date | None]:
        """How many bytes there are, and the first day of them."""
        days = [path.name.removeprefix("date=") for path in self._root.glob("date=*")]
        size = 0
        for path in self._root.rglob("*.parquet"):
            with contextlib.suppress(FileNotFoundError):  # merged in the meantime
                size += path.stat().st_size
        return size, min(map(date.fromisoformat, days), default=None)

    def check(self) -> None:
        """Raise if events cannot currently be written or queried."""
        probe = self._root / f".probe-{uuid4().hex}"
        probe.touch()
        probe.unlink()
        with _connect() as db:
            db.execute("SELECT 1")
