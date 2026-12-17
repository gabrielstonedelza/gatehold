"""Server pins (addendum 01, A6)."""

import hashlib
import sys
from pathlib import Path

import anyio
import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session as DbSession
from sqlmodel import select

from gatehold.control import PinType
from gatehold.events import Transport
from gatehold.policy.pins import Observed, observe_command, problems
from gatehold.proxy import http
from gatehold.proxy.conversation import Conversation, make_id
from gatehold.store.models import Agent, Detection, Role
from gatehold.store.store import Store
from tests.unit.people import person
from tests.unit.test_inventory import client

__all__ = ["client"]


def test_what_a_command_shows(tmp_path: Path) -> None:
    npx = observe_command(["npx", "-y", "@acme/files-mcp@1.4.2", "--root", "."], "/usr/bin/npx")
    assert npx == [Observed(pin_type=PinType.VERSION, value="@acme/files-mcp@1.4.2")]
    uvx = observe_command(["uvx", "Mcp-Fetch[cli]==0.6.1"], "/usr/bin/uvx")
    assert uvx == [Observed(pin_type=PinType.VERSION, value="mcp-fetch@0.6.1")]
    assert observe_command(["npx", "-y", "files-mcp"], "/usr/bin/npx") == []

    script = tmp_path / "server.py"
    script.write_text("print('hi')\n")
    digest = hashlib.sha256(script.read_bytes()).hexdigest()
    by_python = observe_command(["python3.12", str(script)], sys.executable)
    assert by_python == [Observed(pin_type=PinType.BINARY_HASH, value=digest)]
    program = tmp_path / "files-server"
    program.write_bytes(b"\x7fELF...")
    (found,) = observe_command([str(program), "--stdio"], str(program))
    assert found.value == hashlib.sha256(b"\x7fELF...").hexdigest()


def test_how_a_server_differs_from_its_pins() -> None:
    version = Observed(pin_type=PinType.VERSION, value="files-mcp@1.5.0")
    pinned: list[tuple[PinType, str, dict[str, object]]] = [
        (PinType.VERSION, "files-mcp@1.4.2", {})
    ]
    assert problems(pinned, [version], "npx files-mcp@1.5.0") == [
        "The command runs files-mcp@1.5.0; the pin is files-mcp@1.4.2."
    ]
    assert problems(pinned, [], "npx files-mcp") == [
        "The command no longer names a version; the pin is files-mcp@1.4.2."
    ]
    same = [(PinType.VERSION, "files-mcp@1.5.0", {"packages": ["@acme/*"]})]
    assert problems(same, [version], "npx files-mcp@1.5.0") == [
        "The package files-mcp is not among the allowed sources."
    ]
    remote = [(PinType.TLS_FINGERPRINT, "a" * 64, {"hosts": ["*.acme.example"]})]
    seen = [Observed(pin_type=PinType.TLS_FINGERPRINT, value="a" * 64)]
    assert problems(remote, seen, "https://mcp.acme.example/mcp") == []
    assert problems(remote, seen, "https://evil.example/mcp") == [
        "The host evil.example is not among the allowed sources."
    ]


def store_of(client: TestClient) -> Store:
    store: Store = client.app.state.store  # type: ignore[attr-defined]
    return store


def started(command: str) -> Conversation:
    """As ``gatehold wrap`` makes it: the id changes with the command, the name does not."""
    return Conversation(
        server_id=make_id("files", "laptop", command),
        server_name="files",
        transport=Transport.STDIO,
        target=command,
        host="laptop",
    )


def test_the_first_start_pins_and_a_new_version_is_reported(client: TestClient) -> None:
    store = store_of(client)
    first = started("npx files-mcp@1.4.2")
    pinned = Observed(pin_type=PinType.VERSION, value="files-mcp@1.4.2")
    created = store.pins.check(first.info, [pinned])
    assert (created.found, created.refused, created.created) == ([], False, 1)
    with DbSession(store.database) as db:
        assert not db.exec(select(Agent)).all()  # the agent has not said who it is yet

    admin, viewer = person(client, Role.ADMIN), person(client, Role.VIEWER)
    (pin,) = viewer.get("/api/pins").json()
    assert (pin["server"], pin["pin_value"], pin["enforced"]) == ("files", "files-mcp@1.4.2", False)
    assert pin["confirmed_at"] is None

    newer = started("npx files-mcp@1.5.0")
    assert newer.server_id != first.server_id
    seen = [Observed(pin_type=PinType.VERSION, value="files-mcp@1.5.0")]
    reported = store.pins.check(newer.info, seen)
    assert reported.found == ["The command runs files-mcp@1.5.0; the pin is files-mcp@1.4.2."]
    assert not reported.refused
    with DbSession(store.database) as db:
        (detection,) = db.exec(select(Detection).where(Detection.rule == "GH-07.pin_violation"))
    assert detection.severity.value == "high"
    assert detection.explanation.endswith("It was used all the same.")

    assert viewer.put(f"/api/pins/{pin['id']}", json={"enforced": True}).status_code == 403
    changed = admin.put(f"/api/pins/{pin['id']}", json={"enforced": True, "confirm": True})
    assert changed.json()["enforced"] and changed.json()["confirmed_by"] == "admin@example.com"
    assert store.pins.check(newer.info, seen).refused
    assert not store.pins.check(first.info, [pinned]).refused

    assert admin.delete(f"/api/pins/{pin['id']}").status_code == 204
    actions = [entry["action"] for entry in client.get("/api/audit").json()]
    assert {"pin.create", "pin.change", "pin.delete"} <= set(actions)


def test_wrappers_ask_with_their_token(client: TestClient) -> None:
    body = {"session": started("npx files-mcp@1.4.2").info.model_dump(mode="json"), "observed": []}
    assert client.post("/api/pins/check", json=body).status_code == 401


def test_remote_servers_are_checked_by_their_certificate(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = store_of(client)
    presented = ["a" * 64]
    monkeypatch.setattr(http, "certificate_fingerprint", lambda url, context: presented[0])
    monkeypatch.setattr(http, "_tls_checked", {})
    remote = Conversation(
        server_id="remote-1", server_name="docs", transport=Transport.HTTP,
        target="https://mcp.acme.example/mcp", host="laptop",
    )  # fmt: skip

    class State:
        pass

    state = State()
    state.store = store  # type: ignore[attr-defined]

    def refusal() -> str | None:
        http._tls_checked.clear()
        return anyio.run(http._tls_refusal, state, remote, remote.target)

    assert refusal() is None  # pinned
    (pin, _), *_ = store.pins.everyone()
    assert pin.pin_type is PinType.TLS_FINGERPRINT
    store.pins.change(pin.id, actor="ana", enforced=True)
    presented[0] = "b" * 64
    assert refusal() == (
        "Gatehold did not connect the MCP server 'docs': The server presents a different "
        "certificate than the pinned one."
    )

    def unreachable(url: str, context: object) -> str:
        raise OSError

    monkeypatch.setattr(http, "certificate_fingerprint", unreachable)
    assert refusal() is None
