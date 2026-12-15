import json
import os
import signal
import statistics
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

import anyio
import pytest
from mcp.client.client import Client
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp_types import Implementation

from gatehold.config import Settings
from gatehold.events import Decision, Direction
from tests.integration.conftest import (
    MANY_POLICIES,
    SERVER,
    EventReader,
    use_policies,
    use_profiles,
)

GATEHOLD = str(Path(sys.executable).with_name("gatehold"))
SECRET = "ghp_" + "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0LmNbVcXz"
DIRECT = [sys.executable, str(SERVER)]
WRAPPED = [GATEHOLD, "wrap", *DIRECT]


def client(command: list[str], mode: str) -> Client:
    parameters = StdioServerParameters(
        command=command[0], args=command[1:], env={**os.environ, "GATEHOLD_LOG_LEVEL": "warning"}
    )
    return Client(
        stdio_client(parameters),
        mode=mode,
        client_info=Implementation(name="Test Client", version="1"),
    )


async def use_tools(command: list[str], mode: str) -> None:
    async with client(command, mode) as session:
        assert {tool.name for tool in (await session.list_tools()).tools} == {"echo", "fail"}
        result = await session.call_tool("echo", {"text": f"key {SECRET}"})
        # The agent gets exactly what the server said: only the record is redacted.
        assert SECRET in result.model_dump_json()
        assert (await session.call_tool("fail", {})).is_error


def test_agent_works_normally_and_is_recorded(
    live_settings: Settings,
    run_gatehold: Callable[[Settings], None],
    stored_events: EventReader,
    mode: str,
) -> None:
    run_gatehold(live_settings)
    anyio.run(use_tools, WRAPPED, mode)

    events = stored_events(6)
    calls = [event for event in events if event.method == "tools/call"]
    assert [(event.direction, event.tool_name) for event in calls] == [
        (Direction.REQUEST, "echo"),
        (Direction.RESPONSE, "echo"),
        (Direction.REQUEST, "fail"),
        (Direction.RESPONSE, "fail"),
    ]
    request, response = calls[:2]
    assert request.args_redacted and "«redacted:github_token:VcXz»" in request.args_redacted
    assert response.result_redacted and "«redacted:github_token:VcXz»" in response.result_redacted
    # Nobody approved the tool yet: after an upgrade that is only reported.
    assert request.sensitivity_tags == ["tool:pending", "secret:github_token"]
    assert request.policy_decision is Decision.ALERT
    assert response.latency_ms is not None and 0 < response.latency_ms < 5000
    assert request.bytes_out > 0 and response.bytes_in > 0
    assert {event.agent_id.rsplit("-", 1)[0] for event in calls} == {"test-client"}
    assert len({event.session_id for event in events}) == 1
    assert events[0].server_id.startswith("server-py-")


def test_raw_secrets_never_reach_the_disk(
    live_settings: Settings, run_gatehold: Callable[[Settings], None], stored_events: EventReader
) -> None:
    anyio.run(use_tools, WRAPPED, "legacy")  # spooled, because the server is not running
    spooled = list(live_settings.spool_dir.glob("*.json"))
    assert spooled
    run_gatehold(live_settings)
    stored_events(6)
    for path in live_settings.data_dir.rglob("*"):
        assert path.is_dir() or SECRET.encode() not in path.read_bytes()


def test_events_are_kept_until_the_server_is_back(
    live_settings: Settings, run_gatehold: Callable[[Settings], None], stored_events: EventReader
) -> None:
    anyio.run(use_tools, WRAPPED, "legacy")
    run_gatehold(live_settings)
    events = stored_events(6)
    assert len({event.id for event in events}) == len(events)
    deadline = time.monotonic() + 5
    while any(live_settings.spool_dir.iterdir()) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not any(live_settings.spool_dir.iterdir())


def test_tools_still_work_when_recording_is_impossible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "file").touch()
    monkeypatch.setenv("GATEHOLD_DATA_DIR", str(tmp_path / "file" / "data"))
    anyio.run(use_tools, WRAPPED, "legacy")


def run(code: str, data: bytes = b"") -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(  # noqa: S603
        [GATEHOLD, "wrap", sys.executable, "-c", code], input=data, capture_output=True, timeout=30
    )


def test_bytes_pass_through_unchanged(live_settings: Settings) -> None:
    data = b'{"a": 1}\r\nnot json \xff\xfe\n\n' + b"x" * 300_000 + b"\nno newline at the end"
    copy = "import sys, shutil; shutil.copyfileobj(sys.stdin.buffer, sys.stdout.buffer)"
    result = run(copy, data)
    assert result.stdout == data
    assert result.returncode == 0


def test_exit_status_and_stderr_pass_through(live_settings: Settings) -> None:
    result = run("import sys; sys.stderr.write('oops'); sys.exit(7)")
    assert result.returncode == 7
    assert b"oops" in result.stderr


def test_missing_command_is_reported(live_settings: Settings) -> None:
    result = subprocess.run(  # noqa: S603
        [GATEHOLD, "wrap", "no-such-mcp-server"], capture_output=True, timeout=30
    )
    assert result.returncode == 127
    assert b"command not found: no-such-mcp-server" in result.stderr


def test_the_server_does_not_see_the_ingest_token(
    live_settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GATEHOLD_INGEST_TOKEN", "x" * 32)
    assert run("import os; print('GATEHOLD_INGEST_TOKEN' in os.environ)").stdout == b"False\n"


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM])
def test_signals_stop_the_server(live_settings: Settings, number: signal.Signals) -> None:
    code = "import signal, time; signal.signal(signal.SIGINT, signal.SIG_DFL);"
    code += "print('ready', flush=True); time.sleep(60)"
    process = subprocess.Popen(  # noqa: S603
        [GATEHOLD, "wrap", sys.executable, "-c", code],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    assert process.stdout and process.stdout.readline() == b"ready\n"
    process.send_signal(number)
    try:
        assert process.wait(15) == 128 + number
    finally:
        process.kill()
        process.communicate()


def test_a_signal_is_not_missed_while_waiting_for_output() -> None:
    """Python runs no handler for one that does not interrupt the main thread's read."""
    code = """
import os, signal, subprocess, sys, threading
from gatehold.proxy.stdio import _forward_signals

child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], stdout=-1)
_forward_signals(child)
# Another thread takes the signal, so nothing interrupts the read of the main thread.
signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGTERM])
def send():
    signal.pthread_sigmask(signal.SIG_UNBLOCK, [signal.SIGTERM])
    os.kill(os.getpid(), signal.SIGTERM)
threading.Timer(0.5, send).start()
os.read(child.stdout.fileno(), 1)
sys.exit(-child.wait())
"""
    result = subprocess.run([sys.executable, "-c", code], timeout=20, check=False)  # noqa: S603
    assert result.returncode == signal.SIGTERM


def round_trips(command: list[str], count: int) -> list[float]:
    """Milliseconds per message for a server that answers immediately."""
    reply = {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"content": [{"type": "text", "text": "x" * 2000}]},
    }
    code = f"import sys\nfor _ in sys.stdin: print({json.dumps(json.dumps(reply))}, flush=True)"
    process = subprocess.Popen(  # noqa: S603
        [*command, sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    )
    assert process.stdin and process.stdout
    arguments = {"to": "ama@connectdevs.dev", "text": "Some ordinary words. " * 1000}
    params = {"name": "t", "arguments": arguments}
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    line = json.dumps(request).encode() + b"\n"
    times = []
    for _ in range(count):
        start = time.perf_counter()
        process.stdin.write(line)
        process.stdin.flush()
        assert b"error" not in process.stdout.readline()
        times.append((time.perf_counter() - start) * 1000)
    process.communicate()
    return times[50:]  # without the start-up


def test_added_latency_is_within_budget(
    live_settings: Settings, run_gatehold: Callable[[Settings], None]
) -> None:
    # As busy as the addendum's budget assumes: 200 profile rules and 50 policies.
    use_policies(live_settings, MANY_POLICIES)
    use_profiles(live_settings, ["unknown"])
    run_gatehold(live_settings)
    direct, wrapped = round_trips([], 2000), round_trips([GATEHOLD, "wrap"], 2000)
    p95 = [statistics.quantiles(times, n=20)[-1] for times in (direct, wrapped)]
    print(f"\nstdio p95: direct {p95[0]:.2f} ms, through Gatehold {p95[1]:.2f} ms")
    assert p95[1] - p95[0] < 15
    other = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "other"}}
    refused = subprocess.run(  # noqa: S603
        [GATEHOLD, "wrap", sys.executable, "-c", "import sys; sys.stdin.read()"],
        input=json.dumps(other).encode() + b"\n",
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert b"does not allow" in refused.stdout  # the profile was applied
