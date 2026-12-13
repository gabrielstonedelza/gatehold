import stat
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session as DbSession
from sqlmodel import SQLModel, select

from gatehold.config import Settings
from gatehold.store.events import Direction, Event
from gatehold.store.models import Agent, ClientType, Session, Transport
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
        db.add(Session(agent_id="missing", transport=Transport.STDIO))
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
