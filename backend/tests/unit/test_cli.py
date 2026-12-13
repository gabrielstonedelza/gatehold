import socket

import pytest
from typer.testing import CliRunner

from gatehold import __version__
from gatehold.cli import app

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == __version__


def test_up_refuses_public_bind_without_tls() -> None:
    result = runner.invoke(app, ["up", "--host", "0.0.0.0"])  # noqa: S104
    assert result.exit_code == 1
    assert "without TLS" in result.output


def test_status_fails_when_nothing_is_listening(monkeypatch: pytest.MonkeyPatch) -> None:
    with socket.socket() as unused:  # bound but not listening, so connections are refused
        unused.bind(("127.0.0.1", 0))
        monkeypatch.setenv("GATEHOLD_PORT", str(unused.getsockname()[1]))
        result = runner.invoke(app, ["status"])
    assert result.exit_code == 1
    assert "not reachable" in result.output
