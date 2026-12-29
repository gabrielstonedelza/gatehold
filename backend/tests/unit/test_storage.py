"""A server that cannot save says so, and still opens its console."""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NamedTuple

import duckdb
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlmodel import Session as DbSession
from sqlmodel import select

from gatehold.events import Direction, Event, EventBatch
from gatehold.store.models import LoginSession, Role, now
from gatehold.store.storage import Storage
from gatehold.store.store import Store
from tests.unit.people import person
from tests.unit.test_inventory import client

__all__ = ["client"]  # a fixture


class Usage(NamedTuple):
    total: int
    used: int
    free: int


@contextmanager
def full(store: Store) -> Iterator[None]:
    """SQLite's own error for a full disk: its file may not grow."""

    def limit(connection: Any, _record: Any) -> None:
        connection.execute("PRAGMA max_page_count=1")  # what it has already is the least

    event.listen(store.database, "connect", limit)
    store.database.dispose()
    try:
        yield
    finally:
        event.remove(store.database, "connect", limit)
        store.database.dispose()


def batch(agent: str = "a") -> EventBatch:
    big = "x" * 200_000
    return EventBatch(
        events=[
            Event(
                ts=datetime.now(UTC),
                session_id="s",
                agent_id=agent,
                server_id="m",
                direction=Direction.REQUEST,
                method="ping",
                args_redacted=big,
            )
        ]
    )


def health(browser: TestClient) -> Any:
    answer = browser.get("/api/health")
    assert answer.status_code == 200  # restarting would not help
    return answer.json()


def test_a_full_database_is_reported_until_saving_works_again(client: TestClient) -> None:
    store: Store = client.app.state.store  # type: ignore[attr-defined]
    with full(store):
        with pytest.raises(OperationalError, match="full"), store._write() as db:
            db.exec(text("CREATE TABLE filler (x)"))  # type: ignore[call-overload]
            db.exec(text("INSERT INTO filler VALUES (zeroblob(5000000))"))  # type: ignore[call-overload]
        found = health(client)
        assert found["status"] == "error" and found["components"]["storage"] == "error"
        # A change that changes nothing goes through, and proves nothing.
        with store._write():
            pass
        assert health(client)["components"]["storage"] == "error"
    store.check_storage()
    assert health(client)["components"]["storage"] == "ok"


def test_the_console_opens_even_if_nothing_can_be_saved(client: TestClient) -> None:
    store: Store = client.app.state.store  # type: ignore[attr-defined]
    viewer = person(client, Role.VIEWER)
    long_ago = now() - timedelta(minutes=9)
    with DbSession(store.database) as db:
        for login in db.exec(select(LoginSession)):
            login.used_at = long_ago
            db.add(login)
        db.commit()

    def refuse(connection: Any, _record: Any) -> None:
        connection.execute("PRAGMA query_only=ON")

    event.listen(store.database, "connect", refuse)
    store.database.dispose()
    assert viewer.get("/api/overview").status_code == 200
    assert health(viewer)["components"]["storage"] == "error"
    store.check_storage()
    assert store.storage.failing
    event.remove(store.database, "connect", refuse)
    store.database.dispose()
    store.check_storage()
    assert not store.storage.failing


def test_events_that_cannot_be_written_are_reported(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    store: Store = client.app.state.store  # type: ignore[attr-defined]
    announced: list[Any] = []
    monkeypatch.setattr(store.live, "publish", announced.extend)

    def fail(*_: Any) -> None:
        raise duckdb.IOException("No space left on device")

    with monkeypatch.context() as broken:
        broken.setattr(type(store.events), "write", fail)
        for _ in range(2):
            with pytest.raises(duckdb.IOException):
                store.add(batch())
    assert announced == [("storage", {})]  # once, not for each
    assert health(client)["components"]["storage"] == "error"
    store.check_storage()
    assert announced == [("storage", {})] * 2
    store.add(batch())
    assert len(store.events.recent()) == 1


def test_what_cannot_be_stored_twice_is_no_storage_problem(client: TestClient) -> None:
    store: Store = client.app.state.store  # type: ignore[attr-defined]
    with pytest.raises(IntegrityError), store._write() as db:
        db.exec(text("INSERT INTO option (key) VALUES (NULL)"))  # type: ignore[call-overload]
    assert not store.storage.failing


@pytest.mark.parametrize(
    ("total", "free", "state"),
    [
        (500_000_000_000, 100_000_000_000, "ok"),
        (500_000_000_000, 900_000_000, "low"),
        (500_000_000_000, 40_000_000, "error"),
        # A small disk is not low all the time.
        (2_000_000_000, 900_000_000, "ok"),
        (2_000_000_000, 150_000_000, "low"),
        (2_000_000_000, 0, "error"),
    ],
)
def test_it_warns_before_the_disk_is_full(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, total: int, free: int, state: str
) -> None:
    changes: list[str] = []
    watched = Storage(tmp_path, lambda: changes.append("changed"))
    monkeypatch.setattr("shutil.disk_usage", lambda _: Usage(total, total - free, free))
    assert watched.state == state
    watched.tell()
    watched.tell()
    assert len(changes) == (state != "ok")
