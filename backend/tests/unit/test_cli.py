import socket
from pathlib import Path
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
