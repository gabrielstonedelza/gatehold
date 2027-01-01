"""Notifications on the person's computer when something is blocked or waits."""

import json
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session as DbSession
from sqlmodel import select

from gatehold import notify
from gatehold.codeguard import hook as hook_program
from gatehold.codeguard.commands import check_command
from gatehold.control import RequestState
from gatehold.events import Asked
from gatehold.policy.guard import Guard
from gatehold.proxy import stdio
from gatehold.proxy.approval import Outcome, hold
from gatehold.store.models import AuditLog
from tests.unit.people import set_up
from tests.unit.test_approvals import call, conversation, snapshot
from tests.unit.test_code_api import ROOT, hook, report, store_of
from tests.unit.test_code_guard import WORKFLOW
from tests.unit.test_inventory import client

__all__ = ["client", "hook"]


class FakeServer:
    def __init__(self, state: str = "pending", broken: bool = False) -> None:
        self.now, self.broken, self.rejected = state, broken, list[str]()

    def console(self) -> str:
        return "http://localhost:7471"

    def state(self, request: str) -> str:
        return self.now

    def reject(self, request: str) -> None:
        if self.broken:
            raise OSError
        self.rejected.append(request)


class Screen:
    """What the person sees and does."""

    def __init__(self) -> None:
        self.press: str | None = notify.LATER
        self.asked: list[tuple[str, str, list[str]]] = []
        self.banners: list[tuple[str, str]] = []
        self.opened: list[str] = []
        self.server: FakeServer | None = FakeServer()


@pytest.fixture
def screen(monkeypatch: pytest.MonkeyPatch) -> Screen:
    seen = Screen()
    Path(notify._folder()).mkdir(parents=True)

    def ask(title: str, text: str, buttons: list[str], *_: Any) -> str | None:
        seen.asked.append((title, text, buttons))
        return seen.press

    monkeypatch.setattr(notify, "ask", ask)
    monkeypatch.setattr(notify, "_banner", lambda *given: seen.banners.append(given))
    monkeypatch.setattr(notify, "_open", seen.opened.append)
    monkeypatch.setattr(notify, "_server", lambda _by: seen.server)
    return seen


WAITS = {"what": "ci.yml", "why": "It runs by itself", "agent": "Claude Code", "by": "hook",
         "request": "r1", "path": "/approvals?open=r1"}  # fmt: skip


def test_reject_works_from_the_notification(screen: Screen) -> None:
    screen.press = notify.REJECT
    notify.show(WAITS)
    ((title, text, buttons),) = screen.asked
    assert title == "Gatehold needs your decision"
    assert text == "Claude Code waits: ci.yml\n\nIt runs by itself"
    assert buttons[-1] == notify.LATER  # the default has no effect
    assert screen.server is not None and screen.server.rejected == ["r1"]
    assert screen.banners[0][0] == "Rejected"


def test_approve_only_opens_the_console(screen: Screen) -> None:
    screen.press = notify.APPROVE
    notify.show(WAITS)
    assert screen.opened == ["http://localhost:7471/approvals?open=r1"]
    assert screen.server is not None and screen.server.rejected == []


def test_nobody_is_told_that_it_was_rejected_when_it_was_not(screen: Screen) -> None:
    screen.press, screen.server = notify.REJECT, FakeServer(broken=True)
    notify.show(WAITS)
    assert [title for title, _ in screen.banners] == ["Gatehold could not reject this"]


def test_what_is_blocked_is_shown_and_cannot_be_decided(screen: Screen) -> None:
    screen.press = notify.SEE
    notify.show({**WAITS, "request": None, "path": "/approvals?state=blocked&change=CG-1"})
    assert screen.asked[0][0] == "Gatehold blocked something"
    assert screen.asked[0][2] == [notify.SEE, notify.CLOSE]
    assert screen.opened == ["http://localhost:7471/approvals?state=blocked&change=CG-1"]


def test_a_path_cannot_lead_elsewhere(screen: Screen) -> None:
    screen.press = notify.APPROVE
    notify.show({**WAITS, "path": "@evil.example/"})
    assert screen.opened == ["http://localhost:7471/approvals"]


def test_the_same_is_shown_once(screen: Screen) -> None:
    notify.show(WAITS)
    notify.show(WAITS)
    notify.show({**WAITS, "request": "r2"})
    assert len(screen.asked) == 2


def test_what_was_decided_meanwhile_is_not_asked(screen: Screen) -> None:
    screen.server = FakeServer("approved")
    notify.show(WAITS)
    assert screen.asked == []


def test_unanswered_stays_in_the_list_of_notifications(screen: Screen) -> None:
    screen.press = ""
    notify.show(WAITS)
    assert screen.banners == [("Gatehold needs your decision", "Claude Code waits: ci.yml")]


def test_who_was_away_learns_that_time_ran_out(
    screen: Screen, monkeypatch: pytest.MonkeyPatch
) -> None:
    def ask(*_: Any) -> None:
        assert screen.server is not None
        screen.server.now = "expired"

    monkeypatch.setattr(notify, "ask", ask)
    notify.show(WAITS)
    assert screen.banners[0][0] == "Nobody decided in time"


def test_without_a_server_it_is_still_shown(screen: Screen) -> None:
    screen.server = None
    notify.show({**WAITS, "request": None})
    assert screen.asked[0][2] == [notify.CLOSE]


def test_an_agent_cannot_cover_the_screen(screen: Screen, monkeypatch: pytest.MonkeyPatch) -> None:
    """One is on the screen and some wait their turn. The rest become one line each."""
    shown, go = threading.Semaphore(0), threading.Event()

    def ask(*_: Any) -> str:
        shown.release()
        go.wait(20)
        return notify.LATER

    monkeypatch.setattr(notify, "ask", ask)
    threads = [
        threading.Thread(target=notify.show, args=({**WAITS, "request": f"r{n}"},))
        for n in range(notify.AT_ONCE + 3)
    ]
    for thread in threads:
        thread.start()
    assert shown.acquire(timeout=20)
    deadline = time.monotonic() + 20
    while len(screen.banners) < 3 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert len(screen.banners) == 3
    assert not shown.acquire(blocking=False)
    go.set()
    for thread in threads:
        thread.join(20)


def test_names_cannot_change_what_is_shown() -> None:
    assert notify.clean("a\nRejected\x1b[2J\u202egnp.exe\u2028b", 99) == "a Rejected [2Jgnp.exe b"
    assert notify.clean("x" * 500, 20) == "x" * 19 + "…"


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_text_is_never_read_as_a_program(platform: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", platform)
    nasty = '" & (do shell script "touch /tmp/x") & " <b>$(id)</b> --action=Approve'
    command = notify._asking("T", nasty, [notify.REJECT, notify.LATER], 5)
    if platform == "darwin":
        assert command[:3] == ["/usr/bin/osascript", "-e", notify._ASK]
        assert command[4] == nasty
    else:
        assert command.index("--") < len(command) - 2 and "<b>" not in command[-1]


def test_the_question_ends_when_it_is_decided_elsewhere(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(notify, "POLL", 0.1)

    def program(code: str) -> None:
        monkeypatch.setattr(notify, "_asking", lambda *_: [sys.executable, "-c", code])

    program("import time; time.sleep(60)")
    started = time.monotonic()
    assert notify.ask("t", "x", [notify.REJECT, notify.LATER], 50, lambda: False) is None
    assert time.monotonic() - started < 20
    program("print('Reject')")
    assert notify.ask("t", "x", [notify.REJECT, notify.LATER], 50, lambda: True) == notify.REJECT
    program("print('anything else')")
    assert notify.ask("t", "x", [notify.REJECT, notify.LATER], 50, lambda: True) == ""


def test_it_can_be_turned_off_but_not_by_an_agent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert not notify.enabled()  # as in all tests
    monkeypatch.delenv("GATEHOLD_NOTIFY")
    assert notify.enabled()
    notify.switch(False)
    assert not notify.enabled()
    notify.switch(True)
    notify.switch(True)
    assert notify.enabled()
    home = str(tmp_path)
    assert check_command("gatehold notify off", home, home, home)
    assert check_command("touch ~/.gatehold/notify/off", home, home, home)
    assert not check_command("gatehold notify test", home, home, home)


def test_a_process_is_started_once_for_the_same(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GATEHOLD_NOTIFY")
    monkeypatch.setattr(notify, "possible", lambda: True)
    monkeypatch.setattr(notify, "_told", {})
    started = []

    class Process:
        def __init__(self, command: list[str], **given: Any) -> None:
            started.append((command, given))
            self.stdin = (Path(given["cwd"]) / "item").open("wb")

    monkeypatch.setattr("gatehold.notify.subprocess.Popen", Process)
    for _ in range(3):
        notify.tell("w", "y", by="wrap", notice={"request": None, "path": "/activity"})
    ((command, given),) = started
    assert "-P" in command and given["start_new_session"]
    sent = json.loads((Path(given["cwd"]) / "item").read_text())
    assert sent["what"] == "w" and sent["path"] == "/activity"


# --- What the server says


def test_a_change_that_waits_can_be_rejected_but_not_approved_with_the_token(
    client: TestClient, hook: TestClient
) -> None:
    body = {"repo": {"root": ROOT, "host": "laptop", "home": "/Users/someone"},
            "capture_point": "C1", "session": {"client_session": "c-1"},
            "files": [WORKFLOW]}  # fmt: skip
    notice = hook.post("/api/code/changes", json=body).json()["notice"]
    (waiting,) = client.get("/api/approvals?state=pending").json()
    set_up(client)
    assert notice["request"] == waiting["id"]
    assert notice["path"] == f"/approvals?open={waiting['id']}"
    assert notice["what"] == ".github/CODEOWNERS" and notice["why"]
    # Trying again is the same question.
    assert hook.post("/api/code/changes", json=body).json()["notice"] == notice

    decide = f"/api/approvals/{waiting['id']}/decide"
    assert hook.post(decide, json={"decision": "approve_once"}).status_code in (401, 403)
    url = f"/api/approval-requests/{waiting['id']}/reject"
    assert client.post(url, headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert hook.post(url).json()["state"] == "denied"
    assert hook.post(url).status_code == 409
    assert hook.post("/api/approval-requests/none/reject").status_code == 404
    with DbSession(store_of(client).database) as db:
        who = [(row.actor, row.action) for row in db.exec(select(AuditLog))]
    assert ("computer notification", "approval.decide") in who


def test_a_blocked_change_leads_to_itself(client: TestClient, hook: TestClient) -> None:
    body = {"repo": {"root": ROOT, "host": "laptop", "home": "/Users/someone"},
            "session": {"client_session": "c-1"}, "call_id": "1", "cwd": ROOT,
            "command": "git commit --no-verify -m x", "snapshot": {}}  # fmt: skip
    verdict = hook.post("/api/code/commands", json=body).json()
    assert verdict["blocked"], verdict
    (change,) = client.get("/api/code/changes?decision=blocked").json()
    assert verdict["notice"]["request"] is None
    assert verdict["notice"]["path"] == f"/approvals?state=blocked&change={change['reference']}"
    assert report(hook, {"path": f"{ROOT}/a.txt", "after": "a\n"})[0]["decision"] == "allowed"


def test_where_the_console_is(hook: TestClient) -> None:
    found = hook.get("/api/notifications/console").json()
    assert found == {"address": "http://localhost:7471"}
    del hook.headers["Authorization"]
    assert hook.get("/api/notifications/console").status_code == 401


# --- What tells


def test_the_hook_tells_after_it_answered(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    told = []

    def tell(*given: Any, **more: Any) -> None:
        told.append((given, more, capsys.readouterr().out))
        raise RuntimeError  # must not change the answer

    monkeypatch.setattr(notify, "tell", tell)
    hook_program._deny("no", {"what": "a.yml", "why": "w", "request": "r", "path": "/p"})
    ((given, more, answered),) = told
    assert given == ("a.yml", "w") and more["notice"]["request"] == "r"
    assert json.loads(answered)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_wrap_tells_about_blocked_and_waiting_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    told: list[tuple[Any, Any]] = []
    monkeypatch.setattr(stdio, "tell", lambda *given, **more: told.append((given, more["notice"])))
    me = conversation()
    held = Guard(lambda _: snapshot(), "auto").check(call(), me).held
    stdio._tell(call(), me, held, "r7")
    (what, why), notice = told[0]
    assert what == "send_mail on s" and "asks a person to approve" in why
    assert notice == {"path": "/approvals?open=r7", "request": "r7"}

    no = "{name: no-mail, mode: enforce, action: block, scope: {tools: send_mail}}"
    check = Guard(lambda _: snapshot([], no), "auto").check(call(), me)
    stdio._tell(call(), me, stdio._blocking(check))
    (what, why), notice = told[1]
    assert what == "send_mail on s" and "no-mail" in why and notice["request"] is None


@pytest.mark.parametrize("state", [RequestState.PENDING, RequestState.APPROVED])
def test_somebody_is_only_called_if_a_decision_is_needed(state: RequestState) -> None:
    class Waiter:
        def ask(self, _: Asked) -> tuple[str, RequestState, float]:
            return "r", state, 5

        def wait(self, *_: Any) -> RequestState:
            return RequestState.DENIED

        def take(self, _: str) -> bool:
            return True

    called: list[str] = []
    asked: Any = None
    found = hold(Waiter(), asked, longest=None, cancelled=threading.Event(), waits=called.append)
    assert isinstance(found, Outcome)
    assert called == (["r"] if state is RequestState.PENDING else [])
