import contextlib
import os
import sqlite3
import stat
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone

import duckdb
import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session as DbSession
from sqlmodel import SQLModel, select

from gatehold.config import Settings
from gatehold.control import Effect
from gatehold.events import (
    Decision,
    Direction,
    Event,
    EventBatch,
    SessionInfo,
    Transport,
    answer_id,
)
from gatehold.proxy.delivery import Spool
from gatehold.store import events as event_store
from gatehold.store.models import Agent, ClientType, Session
from gatehold.store.store import Store


@pytest.fixture
def store(settings: Settings) -> Iterator[Store]:
    store = Store.open(settings)
    yield store
    store.close()


def make_event(ts: datetime, agent_id: str = "agent1") -> Event:
    return Event(
        ts=ts,
        session_id="s1",
        agent_id=agent_id,
        server_id="fs",
        tool_name="read_file",
        direction=Direction.REQUEST,
        method="tools/call",
        args_redacted='{"path": "a.txt"}',
        latency_ms=1.5,
        sensitivity_tags=["source:env"],
    )


def make_batch(events: list[Event]) -> EventBatch:
    session = SessionInfo(
        session_id="s1",
        agent_id="agent1",
        agent_name="Agent",
        host="laptop",
        server_id="fs",
        server_name="files",
        transport=Transport.STDIO,
        target="run files",
    )
    return EventBatch(events=events, sessions=[session])


def test_data_directory_is_private(settings: Settings, store: Store) -> None:
    assert stat.S_IMODE(settings.data_dir.stat().st_mode) == 0o700


def test_migrations_match_the_models(store: Store) -> None:
    with store.database.connect() as connection:
        assert compare_metadata(MigrationContext.configure(connection), SQLModel.metadata) == []


def test_reopening_keeps_data(settings: Settings, store: Store) -> None:
    seen = datetime(2026, 1, 2, 3, 4, tzinfo=timezone(timedelta(hours=5)))
    with DbSession(store.database) as db:
        db.add(Agent(name="a", client_type=ClientType.CURSOR, host="h", first_seen=seen))
        db.commit()
    store.close()

    reopened = Store.open(settings)
    with DbSession(reopened.database) as db:
        agent = db.exec(select(Agent)).one()
        assert agent.client_type is ClientType.CURSOR
        assert agent.first_seen == seen
        assert agent.first_seen.tzinfo is UTC
    reopened.close()


def test_foreign_keys_are_enforced(store: Store) -> None:
    with DbSession(store.database) as db:
        db.add(Session(agent_id="missing", server_id="missing", transport=Transport.STDIO))
        with pytest.raises(IntegrityError):
            db.commit()


def test_events_round_trip_newest_first(store: Store) -> None:
    assert store.events.recent() == []
    start = datetime(2026, 1, 1, 23, 59, tzinfo=UTC)
    events = [make_event(start + timedelta(minutes=i), f"agent{i % 2}") for i in range(4)]
    store.events.write(events[:3])
    store.events.write(events[3:])
    assert store.events.recent() == events[::-1]
    assert store.events.recent(limit=1) == [events[3]]


def test_events_are_partitioned_by_utc_date_and_agent(settings: Settings, store: Store) -> None:
    local = datetime(2026, 1, 2, 1, 0, tzinfo=timezone(timedelta(hours=5)))
    store.events.write([make_event(local)])
    (file,) = [path for path in settings.events_dir.rglob("*") if path.is_file()]
    assert file.parent.relative_to(settings.events_dir).as_posix() == "date=2026-01-01/agent=agent1"
    assert file.suffix == ".parquet"


@pytest.mark.parametrize("agent_id", ["../../etc", "a/b", "", "x" * 65, "a\n"])
def test_agent_id_cannot_escape_the_events_directory(agent_id: str) -> None:
    with pytest.raises(ValidationError):
        make_event(datetime.now(UTC), agent_id)


def test_repeating_a_batch_does_not_duplicate_it(store: Store) -> None:
    event = make_event(datetime.now(UTC))
    store.events.write([event], "0" * 32)
    store.events.write([event], "0" * 32)
    store.events.write([event])  # the same event in a different file
    assert store.events.recent() == [event]


def test_maintenance_merges_small_files_and_drops_old_days(
    settings: Settings, store: Store
) -> None:
    now = datetime.now(UTC)
    # All on one day, whatever the time is now.
    start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    events = [make_event(start + timedelta(milliseconds=i)) for i in range(25)]
    for event in events:
        store.events.write([event])
    files = list(settings.events_dir.rglob("*.parquet"))
    for path in files[1:]:  # one file is too recent to merge
        os.utime(path, (time.time() - 3600,) * 2)
    store.events.write([make_event(now - timedelta(days=31))])

    store.events.maintain(retention_days=30)
    assert len(list(settings.events_dir.rglob("*.parquet"))) == 2
    assert store.events.recent() == events[::-1]


def test_writing_to_an_expired_day_during_maintenance(store: Store) -> None:
    old = datetime.now(UTC) - timedelta(days=60)
    done = threading.Event()

    def maintain() -> None:
        while not done.is_set():
            store.events.maintain(retention_days=30)

    thread = threading.Thread(target=maintain)
    thread.start()
    try:
        for _ in range(150):
            store.events.write([make_event(old)])
    finally:
        done.set()
        thread.join()


def test_a_damaged_spool_file_does_not_block_the_rest(settings: Settings, store: Store) -> None:
    spool = Spool(settings.spool_dir)
    (settings.spool_dir / "0-damaged.json").write_text("{")
    event = make_event(datetime.now(UTC))
    spool.add(make_batch([event]))
    store.collect_spool(settings.spool_dir)
    assert store.events.recent() == [event]
    assert [path.name for path in settings.spool_dir.iterdir()] == ["0-damaged.rejected"]


def test_a_failed_migration_changes_nothing(settings: Settings) -> None:
    store = Store.open(settings)
    event = make_event(datetime.now(UTC))
    store.add(make_batch([event]))
    with store.database.connect() as connection:
        connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
        connection.exec_driver_sql("ALTER TABLE mcpserver DROP COLUMN last_seen")
        connection.exec_driver_sql("UPDATE alembic_version SET version_num = '0001'")
        connection.exec_driver_sql("DROP TABLE tooluse")
        connection.commit()
    store.close()
    # One server exists, for which the new column has no value: nothing may be half done.
    with pytest.raises(IntegrityError):
        Store.open(settings)
    with sqlite3.connect(settings.sqlite_path) as raw:
        tables = {name for (name,) in raw.execute("SELECT name FROM sqlite_master")}
        assert {"tool", "toolversion", "session"} <= tables
        assert raw.execute("SELECT version_num FROM alembic_version").fetchone() == ("0001",)
    raw.close()


def test_denials_by_profiles_are_counted_per_agent(store: Store) -> None:
    now = datetime.now(UTC)
    denied = make_event(now).model_copy(
        update={"profile_decision": Effect.DENY, "policy_decision": Decision.BLOCK}
    )
    events = [
        denied,
        denied.model_copy(update={"id": "other", "agent_id": "agent2"}),
        # Monitored: the profile would deny it, but it went through.
        make_event(now).model_copy(update={"profile_decision": Effect.DENY}),
        make_event(now).model_copy(update={"profile_decision": Effect.ALLOW}),
        denied.model_copy(update={"id": "old", "ts": now - timedelta(days=2)}),
    ]
    store.events.write(events)
    assert store.events.count_denials(now - timedelta(hours=24)) == {"agent1": 1, "agent2": 1}


def make_answer(request: Event, after: timedelta) -> Event:
    return request.model_copy(
        update={
            "id": answer_id(request.id),
            "ts": request.ts + after,
            "direction": Direction.RESPONSE,
        }
    )


def test_calls_come_with_their_answers(store: Store) -> None:
    start = datetime(2026, 1, 1, 23, 30, tzinfo=UTC)
    requests = [make_event(start + timedelta(minutes=i), f"agent{i % 3}") for i in range(6)]
    # The first is answered on the next day, and the last never.
    answers = [make_answer(request, timedelta(minutes=40)) for request in requests[:-1]]
    for event in [*requests, *answers]:
        store.events.write([event])
    store.events.write([requests[0], answers[0]])  # again, in a different file

    found = store.events.search(limit=10, direction=Direction.REQUEST)
    calls = store.events.calls(found)
    assert calls == list(zip(requests, [*answers, None], strict=True))[::-1]
    assert [request for request, _ in calls] == store.events.load(found)
    assert {r.id: a for r, a in calls if a} == store.events.answers(requests)


def test_an_answer_of_another_agent_is_not_shown(store: Store) -> None:
    request = make_event(datetime(2026, 1, 1, tzinfo=UTC))
    other = make_event(request.ts, "agent2")
    fake = make_answer(request, timedelta(seconds=1)).model_copy(update={"agent_id": "agent2"})
    store.events.write([request, other, fake])
    calls = store.events.calls(store.events.search(limit=10, direction=Direction.REQUEST))
    assert dict((request.id, answer) for request, answer in calls) == {
        request.id: None,
        other.id: None,
    }


@pytest.mark.parametrize("agents", [1, 12])
def test_the_number_of_queries_does_not_grow_with_the_agents(
    store: Store, monkeypatch: pytest.MonkeyPatch, agents: int
) -> None:
    start = datetime(2026, 1, 1, 23, 59, tzinfo=UTC)
    requests = [make_event(start, f"agent{i}") for i in range(agents)]
    store.events.write([*requests, *(make_answer(r, timedelta(minutes=2)) for r in requests)])

    reads, opened = 0, 0
    reading, connect = store.events._reading, event_store._connect

    def count_reads() -> contextlib.AbstractContextManager[duckdb.DuckDBPyConnection]:
        nonlocal reads
        reads += 1
        return reading()

    def count_connections() -> duckdb.DuckDBPyConnection:
        nonlocal opened
        opened += 1
        return connect()

    monkeypatch.setattr(store.events, "_reading", count_reads)
    monkeypatch.setattr(event_store, "_connect", count_connections)
    for _ in range(2):
        calls = store.events.calls(store.events.search(limit=100, direction=Direction.REQUEST))
        assert len(calls) == agents
        assert all(answer for _, answer in calls)
    assert reads == 4  # to search, and to load everything found
    assert opened == 1


def test_queries_see_changed_files_and_survive_a_broken_connection(store: Store) -> None:
    first = make_event(datetime.now(UTC))
    second = first.model_copy(update={"tool_name": "write_file"})
    store.events.write([first], "0" * 32)
    assert store.events.recent() == [first]
    store.events.write([second], "0" * 32)
    assert store.events.recent() == [second]

    with pytest.raises(duckdb.FatalException), store.events._reading():
        raise duckdb.FatalException("database has been invalidated")
    assert store.events.recent() == [second]


def test_the_connection_for_queries_cannot_fetch_extensions(store: Store) -> None:
    with store.events._reading() as db:
        settings = db.execute(
            "SELECT value FROM duckdb_settings() WHERE name IN "
            "('autoinstall_known_extensions', 'autoload_known_extensions')"
        ).fetchall()
    assert settings == [("false",), ("false",)]
