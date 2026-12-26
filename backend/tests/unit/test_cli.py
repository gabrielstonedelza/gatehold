import socket
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from typing import Any

import pytest
from typer.testing import CliRunner

from gatehold import __version__
from gatehold.cli import app

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == __version__


def test_up_uses_tls_when_others_can_reach_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started: dict[str, Any] = {}
    monkeypatch.setattr("uvicorn.run", lambda _app, **options: started.update(options))
    monkeypatch.setenv("GATEHOLD_DATA_DIR", str(tmp_path / "data"))
    result = runner.invoke(app, ["up", "--host", "0.0.0.0"])  # noqa: S104
    assert result.exit_code == 0
    assert started["ssl_certfile"] == (tmp_path / "data/tls/server.crt").resolve()
    assert started["ssl_certfile"].is_file()
    assert started["ssl_keyfile"].is_file()
    assert runner.invoke(app, ["up"]).exit_code == 0
    assert started["ssl_certfile"] is None


def test_status_fails_when_nothing_is_listening(monkeypatch: pytest.MonkeyPatch) -> None:
    with socket.socket() as unused:  # bound but not listening, so connections are refused
        unused.bind(("127.0.0.1", 0))
        monkeypatch.setenv("GATEHOLD_PORT", str(unused.getsockname()[1]))
        result = runner.invoke(app, ["status"])
    assert result.exit_code == 1
    assert "not reachable" in result.output


def test_admin_reset_lets_someone_back_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from gatehold.config import Settings
    from gatehold.store.store import Store

    monkeypatch.setenv("GATEHOLD_DATA_DIR", str(tmp_path / "data"))
    store = Store.open(Settings())
    store.accounts.set_up("ama@example.com", "a long enough password")
    store.close()
    missing = runner.invoke(app, ["admin", "reset", "--email", "kofi@example.com"])
    assert missing.exit_code == 1 and "no account" in missing.output
    result = runner.invoke(app, ["admin", "reset", "--email", "Ama@example.com"])
    assert result.exit_code == 0, result.output
    link = result.output.strip().splitlines()[-1]
    assert link.startswith("http://localhost:7471/invite#")
    store = Store.open(Settings())
    try:
        user = store.accounts.accept(link.partition("#")[2], "another long password")
        assert user is not None and user.email == "ama@example.com"
    finally:
        store.close()


def test_setup_url_needs_a_server(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("GATEHOLD_DATA_DIR", str(tmp_path / "data"))
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        monkeypatch.setenv("GATEHOLD_PORT", str(probe.getsockname()[1]))
        result = runner.invoke(app, ["setup-url"])
    assert result.exit_code == 1 and "not reachable" in result.output
    assert "docker compose -p gatehold exec gatehold gatehold setup-url" in result.output


@pytest.mark.parametrize("status", [401, 503])
def test_setup_url_beside_a_server_in_docker(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, status: int
) -> None:
    """The server's token is in its container, so it refuses the one of this computer."""
    monkeypatch.setenv("GATEHOLD_DATA_DIR", str(tmp_path / "data"))

    class Refuses(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.send_response(status)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Refuses)
    thread = Thread(target=server.handle_request)
    thread.start()
    try:
        monkeypatch.setenv("GATEHOLD_PORT", str(server.server_port))
        result = runner.invoke(app, ["setup-url"])
    finally:
        thread.join(timeout=10)
        server.server_close()
    assert result.exit_code == 1 and "HTTP" not in result.output
    assert "docker compose -p gatehold exec gatehold gatehold setup-url" in result.output
