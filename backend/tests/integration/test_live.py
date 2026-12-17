"""The live stream, which needs a real server."""

import json
import queue
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import httpx2
import pytest

from gatehold.api import live as api
from gatehold.config import Settings
from gatehold.store import live
from tests.integration.conftest import EventReader, use_policies
from tests.integration.test_http import CALL, fake_upstream, with_server
from tests.unit.people import secure

Run = Callable[[Settings], None]
Messages = queue.Queue[tuple[str, Any] | None]

ABOUT = {"id", "title", "severity", "status"}
PASSWORD = "correct horse battery"  # noqa: S105 (only for these tests)


def admin(settings: Settings) -> httpx2.Client:
    token = settings.load_admin_token()
    return httpx2.Client(
        base_url=f"{settings.local_url}/api", headers={"Authorization": f"Bearer {token}"}
    )


@contextmanager
def logged_in(settings: Settings) -> Iterator[httpx2.Client]:
    """The first administrator, as a browser."""
    url = f"{settings.local_url}/api"
    admin = {"Authorization": f"Bearer {settings.load_admin_token()}"}
    link = httpx2.post(f"{url}/auth/setup-token", headers=admin).json()["url"]
    setup = {"token": link.partition("#token=")[2], "email": "a@b.example", "password": PASSWORD}
    with httpx2.Client(base_url=url, headers={"X-Gatehold": "1"}) as browser:
        assert browser.post("/auth/setup", json=setup).is_success
        secure(browser, api="")
        yield browser


@contextmanager
def watching(browser: httpx2.Client) -> Iterator[Messages]:
    """What the stream says. None when the server has ended it."""
    messages: Messages = queue.Queue()
    ready, done = threading.Event(), threading.Event()

    def read() -> None:
        kind = ""
        try:
            with browser.stream("GET", "/live", timeout=30) as response:
                assert response.headers["content-type"].startswith("text/event-stream")
                for line in response.iter_lines():
                    ready.set()
                    if done.is_set():
                        return
                    if line.startswith("event: "):
                        kind = line.removeprefix("event: ")
                    elif line.startswith("data: "):
                        messages.put((kind, json.loads(line.removeprefix("data: "))))
        except httpx2.HTTPError:
            pass  # the test is over, and the server with it
        finally:
            messages.put(None)

    thread = threading.Thread(target=read, daemon=True)
    thread.start()
    assert ready.wait(10)
    try:
        yield messages
    finally:
        done.set()
        thread.join(5)


def test_calls_detections_and_cases_are_announced(
    live_settings: Settings, run_gatehold: Run
) -> None:
    with fake_upstream() as (port, _):
        run_gatehold(with_server(live_settings, port))
        with logged_in(live_settings) as browser, watching(browser) as messages:
            arguments = {"command": "rm -rf ~", "note": "private"}
            call = {**CALL, "params": {"name": "run_command", "arguments": arguments}}
            httpx2.post(f"{live_settings.local_url}/mcp/tools", json=call)
            assert browser.post("/cases", json={"title": "Look at this"}).is_success
            found: dict[str, Any] = {}
            while not {"event", "detection", "case"} <= found.keys():
                message = messages.get(timeout=10)
                assert message
                found[message[0]] = message[1]
    assert found["event"]["tool_name"] in ("run_command", None)
    assert "private" not in json.dumps(found)
    assert found["case"].keys() == found["detection"].keys() == ABOUT


def test_the_stream_ends_when_access_does(
    live_settings: Settings, run_gatehold: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(api, "CHECK_SECONDS", 0.3)
    run_gatehold(live_settings)
    with logged_in(live_settings) as browser, watching(browser) as messages:
        time.sleep(1)
        assert messages.empty()
        assert browser.post("/auth/logout").is_success
        assert messages.get(timeout=5) is None


def test_the_number_of_viewers_is_limited(
    live_settings: Settings, run_gatehold: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(live, "MAX_SUBSCRIBERS", 1)
    monkeypatch.setattr(api, "CHECK_SECONDS", 0.2)
    run_gatehold(live_settings)
    with admin(live_settings) as client:
        with watching(client):
            assert client.get("/live").status_code == 503
        # Whoever left makes room.
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with client.stream("GET", "/live") as response:
                if response.status_code == 200:
                    return
            time.sleep(0.2)
    pytest.fail("the place was not given back")


def test_calls_stay_fast_while_people_watch(
    live_settings: Settings, run_gatehold: Run, stored_events: EventReader
) -> None:
    use_policies(live_settings)
    with fake_upstream() as (port, _):
        run_gatehold(with_server(live_settings, port))
        url = f"{live_settings.local_url}/mcp/tools"
        with admin(live_settings) as client, watching(client), httpx2.Client() as agent:
            times = []
            for _ in range(300):
                start = time.perf_counter()
                agent.post(url, json=CALL)
                times.append((time.perf_counter() - start) * 1000)
    p95 = sorted(times)[int(len(times) * 0.95)]
    print(f"\nHTTP p95 with a viewer: {p95:.2f} ms")
    assert p95 < 15
