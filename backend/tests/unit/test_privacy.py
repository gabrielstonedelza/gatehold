"""What was recorded stays on this computer."""

from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import AnyHttpUrl, SecretStr

from gatehold.api.app import create_app
from gatehold.config import Settings
from gatehold.local import is_here
from tests.unit.receivers import http_receiver, wait_until
from tests.unit.test_exporters import attack

AWAY = {"type": "webhook", "url": "https://hooks.example.com/secret-path"}


@pytest.fixture
def settings(settings: Settings) -> Settings:
    settings.encryption_key = SecretStr("k" * 40)
    settings.servers = {"github": AnyHttpUrl("https://mcp.example.com/mcp/")}
    return settings


def open_client(settings: Settings) -> TestClient:
    return TestClient(
        create_app(settings), headers={"Authorization": f"Bearer {settings.load_admin_token()}"}
    )


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    with open_client(settings) as client:
        yield client


def exporter(config: dict[str, Any], **more: Any) -> dict[str, Any]:
    return {"name": "Team", "config": config, **more}


@pytest.mark.parametrize(
    ("host", "here"),
    [
        ("localhost", True),
        ("127.0.0.1", True),
        ("127.8.9.1", True),
        ("[::1]", True),
        ("host.docker.internal", True),
        ("0.0.0.0", False),  # noqa: S104
        ("192.168.1.5", False),
        ("localhost.example.com", False),
        ("127.0.0.1.example.com", False),
        ("gatehold", False),
        ("", False),
    ],
)
def test_only_names_that_always_mean_this_computer_count(host: str, here: bool) -> None:
    assert is_here(host) is here


@pytest.mark.parametrize(
    "config",
    [
        AWAY,
        {"type": "hec", "url": "https://splunk.example.com", "token": "t"},
        {"type": "cef", "host": "10.0.0.5"},
    ],
)
def test_exporters_to_other_computers_are_refused(
    client: TestClient, config: dict[str, Any]
) -> None:
    refused = client.post("/api/exporters", json=exporter(config))
    assert refused.status_code == 422
    assert "GATEHOLD_LOCAL_ONLY" in refused.text
    assert client.get("/api/exporters").json() == []
    # One that is off sends nothing, and cannot be switched on or tested either.
    created = client.post("/api/exporters", json=exporter(config, enabled=False)).json()
    url = f"/api/exporters/{created['id']}"
    assert client.put(url, json=exporter({}, enabled=True)).status_code == 422
    tested = client.post(f"{url}/test").json()
    assert not tested["delivered"]
    assert "GATEHOLD_LOCAL_ONLY" in tested["problem"]


def test_an_older_exporter_stops_when_the_server_is_locked(settings: Settings) -> None:
    settings.local_only = False
    with open_client(settings) as client:
        assert client.post("/api/exporters", json=exporter(AWAY)).status_code == 201
        assert client.get("/api/privacy").json()["ways"][0]["state"] == "on"
    settings.local_only = True
    with open_client(settings) as client:
        attack(client)
        problem = wait_until(lambda: client.get("/api/exporters").json()[0]["problem"])
        assert "GATEHOLD_LOCAL_ONLY" in problem
        [way, server] = client.get("/api/privacy").json()["ways"]
        assert way == {
            "kind": "exporter",
            "name": "Team",
            "host": "hooks.example.com",
            "here": False,
            "state": "locked",
        }
        assert server["kind"] == "server"


def test_a_proxy_does_not_take_local_exports_away(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    with http_receiver() as receiver, http_receiver() as proxy:
        monkeypatch.setenv("HTTP_PROXY", proxy.url)
        monkeypatch.setenv("ALL_PROXY", proxy.url)
        config = {"type": "webhook", "url": receiver.url}
        created = client.post("/api/exporters", json=exporter(config)).json()
        assert client.post(f"/api/exporters/{created['id']}/test").json()["delivered"]
        assert len(receiver.requests) == 1
        assert proxy.requests == []


def test_the_analyst_is_locked_unless_its_provider_is_here(settings: Settings) -> None:
    change = {
        "provider": "anthropic",
        "model": "claude-opus-5-5",
        "key": "sk-hunter2",
        "enabled": True,
        "include_content": False,
    }
    settings.local_only = False
    with open_client(settings) as client:
        assert client.put("/api/analyst", json=change).json()["enabled"]
    settings.local_only = True
    with open_client(settings) as client:
        assert client.put("/api/analyst", json=change).status_code == 409
        shown = client.get("/api/analyst").json()
        assert (shown["locked"], shown["enabled"]) == (True, False)
        wanted = {"task": "ask", "about": "Who is busy?"}
        refused = client.post("/api/analyst/preview", json=wanted)
        assert refused.status_code == 409
        assert "GATEHOLD_LOCAL_ONLY" in refused.text
        assert client.get("/api/privacy").json()["ways"][0]["state"] == "locked"
    settings.analyst_url = AnyHttpUrl("http://127.0.0.1:1")
    with open_client(settings) as client:
        assert client.put("/api/analyst", json=change).json()["enabled"]


def test_it_says_what_is_kept(client: TestClient, settings: Settings) -> None:
    before = client.get("/api/privacy").json()
    assert before["local_only"] is True
    assert before["data_dir"] == str(settings.data_dir)
    assert before["kept"]["message_bytes"] == 0
    assert before["kept"]["oldest_messages"] is None
    attack(client)
    after = client.get("/api/privacy").json()["kept"]
    assert after["message_bytes"] > 0
    assert after["oldest_messages"]
    assert after["database_bytes"] > 0
    assert after["agents"] == 1
    assert after["detections"] >= 1
