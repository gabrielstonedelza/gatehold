"""The daily report on what agents did, who has read it, and the windows of an agent."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from gatehold.config import Settings
from gatehold.events import Decision, Direction, Event, EventBatch, SessionInfo, Transport
from gatehold.governance import daily
from gatehold.proxy import stdio
from gatehold.store.models import Role, now
from gatehold.store.options import DailyReport
from gatehold.store.store import Store
from tests.unit.people import person, visitor
from tests.unit.test_approvals import store_of
from tests.unit.test_exporters import client, receiver, settings

__all__ = ["client", "receiver", "settings"]

NOON = datetime.now(UTC).replace(hour=12, minute=0, second=0, microsecond=0) - timedelta(days=3)


def work(
    store: Store,
    ts: datetime,
    *tools: str,
    client: str | None = "process 1",
    workspace: str | None = "shop",
    session: str = "",
    ended: bool = False,
    **more: Any,
) -> None:
    session = session or f"{client}-{workspace}"
    info = SessionInfo(
        session_id=session,
        agent_id="claude-code-1",
        agent_name="claude-code",
        host="laptop",
        server_id="files",
        server_name="files",
        transport=Transport.STDIO,
        target="run",
        client=client,
        workspace=workspace,
        ended_at=ts if ended else None,
    )
    events = [
        Event(
            ts=ts,
            session_id=session,
            agent_id="claude-code-1",
            server_id="files",
            tool_name=tool,
            direction=Direction.REQUEST,
            method="tools/call",
            args_redacted='{"path": "/private/plans"}',
            **more,
        )
        for tool in tools
    ]
    store.add(EventBatch(events=events, sessions=[info]))


def plan(store: Store, time: str = "18:00", zone: str = "UTC") -> None:
    store.options.set_daily_report(DailyReport(time=time, time_zone=zone), actor="test")


def filed(client: TestClient) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = client.get("/api/reports").json()
    return [client.get(f"/api/reports/{one['id']}").json() for one in found]


@pytest.fixture(autouse=True)
def only_when_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests decide themselves what time it is."""

    async def nothing(_: Store) -> None:
        pass

    monkeypatch.setattr("gatehold.api.app._file_reports", nothing)


# --- When


def test_the_time_is_in_the_chosen_zone_also_when_clocks_change() -> None:
    accra = DailyReport(time="18:00", time_zone="Africa/Accra")
    berlin = DailyReport(time="18:00", time_zone="Europe/Berlin")
    at = datetime(2026, 7, 1, 17, 0, tzinfo=UTC)
    assert daily.last_due(accra, at) == datetime(2026, 6, 30, 18, tzinfo=UTC)
    assert daily.last_due(berlin, at) == datetime(2026, 7, 1, 16, tzinfo=UTC)
    assert daily.next_due(berlin, at) == datetime(2026, 7, 2, 16, tzinfo=UTC)
    # Clocks go back on 25 October: that day has 25 hours.
    at = datetime(2026, 10, 24, 17, 0, tzinfo=UTC)
    assert daily.last_due(berlin, at) == datetime(2026, 10, 24, 16, tzinfo=UTC)
    assert daily.next_due(berlin, at) == datetime(2026, 10, 25, 17, tzinfo=UTC)


def test_each_report_begins_where_the_last_one_ended(client: TestClient) -> None:
    store = store_of(client)
    plan(store)
    six = NOON.replace(hour=18)
    work(store, six - timedelta(hours=1), "read")
    work(store, six + timedelta(minutes=1), "write", "write")

    assert daily.file_if_due(store, six - timedelta(seconds=1)) is None  # not yet
    assert daily.file_if_due(store, six) is not None
    assert daily.file_if_due(store, six + timedelta(minutes=30)) is None  # once a day
    (first,) = filed(client)
    assert first["type"] == "activity" and first["generated_by"] == "gatehold"
    assert "1 agent made 1 tool call: 0 blocked" in first["markdown"]

    # The server was off for a day: one report covers it all, the evening too.
    assert daily.file_if_due(store, six + timedelta(days=2, hours=3)) is not None
    second = filed(client)[0]
    assert "1 agent made 2 tool calls" in second["markdown"]
    assert second["period"] == f"{six.date()}..{six.date() + timedelta(days=2)}"


def test_a_quiet_day_is_reported_but_not_a_server_nobody_uses(client: TestClient) -> None:
    store = store_of(client)
    plan(store)
    six = NOON.replace(hour=18)
    assert daily.file_if_due(store, six) is None and filed(client) == []
    work(store, six + timedelta(hours=1), "read")
    assert daily.file_if_due(store, six + timedelta(days=1))
    assert daily.file_if_due(store, six + timedelta(days=2))
    assert "No agent did anything that Gatehold saw." in filed(client)[0]["markdown"]


def test_a_report_that_cannot_be_kept_is_made_again_later(
    client: TestClient, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = store_of(client)
    plan(store)
    work(store, NOON, "read")
    with monkeypatch.context() as broken:

        def fail(*_: Any, **__: Any) -> None:
            raise OSError("full")

        broken.setattr(type(store.reports), "_add", fail)
        with pytest.raises(OSError, match="full"):
            daily.file_if_due(store, NOON.replace(hour=18))
    assert list((settings.data_dir / "reports").iterdir()) == []
    assert daily.file_if_due(store, NOON.replace(hour=19))


# --- What is in it


def test_it_says_who_did_what_and_what_stopped_it(client: TestClient) -> None:
    store = store_of(client)
    plan(store, zone="Asia/Tokyo")
    block: dict[str, Any] = {"policy_decision": Decision.BLOCK}
    work(store, NOON, "read", "read", "list")
    work(store, NOON, "read", client="process 2", workspace="blog")
    work(store, NOON, "list", "list", sensitivity_tags=["policy:no-lists"], **block)
    work(store, NOON, "drop", profile_decision="deny", **block)
    work(store, NOON, "pay", approval_request_id="a", sensitivity_tags=["policy:p"], **block)
    work(store, NOON, "a|b\n# c", cap_triggered="c", **block)
    work(store, NOON, "new", sensitivity_tags=["tool:pending"], **block)
    work(store, NOON, "x", **block)
    work(store, NOON, "seen", policy_decision=Decision.ALERT)
    assert daily.file_if_due(store, NOON + timedelta(days=1))
    text = filed(client)[0]["markdown"]
    assert "1 agent made 12 tool calls: 7 blocked, 1 allowed with an alert." in text
    assert "(Asia/Tokyo)" in text and f"{NOON + timedelta(hours=9):%d %b %H:%M}" in text
    assert "| claude-code | shop | 11 | 7 | 1 | files | list (3), read (2)" in text
    assert "| claude-code | blog | 1 | 0 | 0 | files | read (1) |" in text
    for row in (
        "| list | 2 | The policy no-lists |",
        "| drop | 1 | The agent's profile |",
        "| pay | 1 | No person approved it |",
        "| a\\|b # c | 1 | A usage cap |",
        "| new | 1 | The tool is not approved |",
        "| x | 1 | A kill switch or a blocked server |",
    ):
        assert row in text
    assert "/private/plans" not in text


def test_people_can_make_one_for_any_days(client: TestClient) -> None:
    work(store_of(client), NOON, "read")
    analyst = person(client, Role.ANALYST)
    days = {"start": f"{NOON:%Y-%m-%d}", "end": f"{NOON:%Y-%m-%d}"}
    made = analyst.post("/api/reports", json={"type": "activity", **days})
    assert made.status_code == 201 and "made 1 tool call:" in made.json()["markdown"]


# --- Settings


def test_administrators_choose_when(client: TestClient) -> None:
    admin, viewer = person(client, Role.ADMIN), person(client, Role.VIEWER)
    shown = viewer.get("/api/reports/daily").json()
    assert (shown["enabled"], shown["time"]) == (True, "18:00")
    wanted = {"enabled": True, "time": "17:30", "time_zone": "Africa/Accra"}
    assert viewer.put("/api/reports/daily", json=wanted).status_code == 403
    changed = admin.put("/api/reports/daily", json=wanted).json()
    assert changed["time_zone"] == "Africa/Accra" and "T17:30:00" in changed["next_at"]
    for wrong in ({"time": "25:00"}, {"time": "5pm"}, {"time_zone": "Nowhere/Land"}):
        assert admin.put("/api/reports/daily", json={**wanted, **wrong}).status_code == 422
    for zone in ("../../etc/passwd", "/etc/passwd", ""):
        response = admin.put("/api/reports/daily", json={**wanted, "time_zone": zone})
        assert response.status_code == 422
    off = admin.put("/api/reports/daily", json={**wanted, "enabled": False}).json()
    assert off["next_at"] is None
    assert daily.file_if_due(store_of(client)) is None


def test_the_first_administrator_brings_the_time_zone(client: TestClient) -> None:
    url = client.post("/api/auth/setup-token").json()["url"]
    body = {
        "token": url.partition("#token=")[2],
        "email": "ama@example.com",
        "password": "correct horse battery",
        "time_zone": "Africa/Accra",
    }
    response = visitor(client).post("/api/auth/setup", json=body)
    assert response.status_code == 200, response.text
    assert store_of(client).options.daily_report.time_zone == "Africa/Accra"


# --- Unread


def test_unread_reports_are_counted_for_each_person(client: TestClient) -> None:
    store = store_of(client)
    ama = person(client, Role.VIEWER)
    kofi = person(client, Role.VIEWER, "kofi@example.com")

    def unread(browser: TestClient) -> int:
        return sum(one["unread"] for one in browser.get("/api/reports").json())

    plan(store)
    six = NOON.replace(hour=18)
    work(store, NOON, "read")
    for later in range(3):
        assert daily.file_if_due(store, six + timedelta(days=later))
    assert (unread(ama), unread(kofi)) == (3, 3)
    # Nobody in particular has read anything, or not.
    assert unread(client) == 0

    newest, middle, _ = ama.get("/api/reports").json()
    assert ama.put(f"/api/reports/{middle['id']}/read").status_code == 204
    assert unread(ama) == 1
    assert ama.get(f"/api/reports/{newest['id']}").json()["unread"] is True
    ama.put(f"/api/reports/{newest['id']}/read")
    assert (unread(ama), unread(kofi)) == (0, 3)
    # Reading an old one again does not bring back the others.
    ama.put(f"/api/reports/{middle['id']}/read")
    assert unread(ama) == 0

    # What somebody made themselves is not news, and it does not settle the daily ones.
    days = {"start": f"{NOON:%Y-%m-%d}", "end": f"{NOON:%Y-%m-%d}"}
    analyst = person(client, Role.ANALYST)
    assert unread(analyst) == 0  # from before they came
    made = analyst.post("/api/reports", json={"type": "activity", **days}).json()
    assert made["unread"] is False
    kofi.put(f"/api/reports/{made['id']}/read")
    assert unread(kofi) == 3
    assert kofi.put("/api/reports/nothing/read").status_code == 404

    assert daily.file_if_due(store, six + timedelta(days=3))
    assert (unread(ama), unread(kofi), unread(analyst)) == (1, 4, 1)


# --- Windows


def test_each_window_of_an_agent_is_told_apart(client: TestClient) -> None:
    store, moment = store_of(client), now() - timedelta(minutes=5)
    work(store, moment, "read")
    work(store, moment, "read", session="other server")
    work(store, moment - timedelta(hours=1), "read", client="process 2", workspace="blog")
    work(store, moment, "read", client="process 3", workspace="old", ended=True)
    work(store, moment, "read", client=None, workspace=None)
    work(store, moment - timedelta(days=2), "read", client="process 4", workspace="gone")
    found = person(client, Role.VIEWER).get("/api/windows").json()
    assert {one["workspace"] for one in found} == {"shop", "blog", "old", None}
    assert [one["open"] for one in found] == [True, True, True, False]
    shop = next(one for one in found if one["workspace"] == "shop")
    assert set(shop["sessions"]) == {"process 1-shop", "other server"}
    assert len({one["id"] for one in found}) == 4
    assert {one["agent_id"] for one in found} == {"claude-code-1"}
    # They are one agent for everything else.
    assert len(client.get("/api/agents").json()) == 1


def test_only_the_name_of_the_folder_is_told(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "shop"
    project.mkdir()
    monkeypatch.chdir(project)
    assert stdio.workspace() == "shop"
    monkeypatch.setenv("HOME", str(project.resolve()))
    assert stdio.workspace() is None
    monkeypatch.chdir("/")
    assert stdio.workspace() is None
