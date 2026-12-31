import json
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
import uvicorn

from gatehold.api.app import create_app
from gatehold.config import Settings
from gatehold.events import Event
from gatehold.store.events import EventStore

SERVER = Path(__file__).parent / "server.py"
KNOWN_AGENTS = json.dumps(
    sorted({"pytest", "agent.py", "python", "python3", "Python", Path(sys.executable).name,
            Path(sys.executable).resolve().name})
)  # fmt: skip
"""These tests take the place of an agent."""

EventReader = Callable[[int], list[Event]]


@pytest.fixture(params=["legacy", "2026-07-28"])
def mode(request: pytest.FixtureRequest) -> str:
    """Both generations of the MCP protocol."""
    return str(request.param)


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def wait_for_port(port: int) -> None:
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
        except OSError:
            time.sleep(0.05)
        else:
            return
    raise TimeoutError(f"nothing is listening on port {port}")


@pytest.fixture
def upstream_port() -> Iterator[int]:
    """The test MCP server over Streamable HTTP."""
    port = free_port()
    process = subprocess.Popen([sys.executable, str(SERVER), str(port)])  # noqa: S603
    try:
        wait_for_port(port)
        yield port
    finally:
        process.terminate()
        process.wait()


@pytest.fixture
def live_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    """Settings that a ``gatehold wrap`` subprocess picks up as well."""
    monkeypatch.setenv("GATEHOLD_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("GATEHOLD_PORT", str(free_port()))
    monkeypatch.setenv("GATEHOLD_ENCRYPTION_KEY", "only-for-these-tests-" * 2)
    monkeypatch.setenv("GATEHOLD_KNOWN_AGENTS", KNOWN_AGENTS)
    return Settings()


@pytest.fixture
def run_gatehold() -> Iterator[Callable[[Settings], None]]:
    running: list[tuple[uvicorn.Server, threading.Thread]] = []

    def start(settings: Settings) -> None:
        server = uvicorn.Server(
            uvicorn.Config(
                create_app(settings),
                port=settings.port,
                log_config=None,
                timeout_graceful_shutdown=2,
            )
        )
        thread = threading.Thread(target=server.run)
        thread.start()
        running.append((server, thread))
        wait_for_port(settings.port)

    yield start
    for server, thread in running:
        server.should_exit = True
        thread.join(15)


@pytest.fixture
def stored_events(live_settings: Settings) -> EventReader:
    def read(minimum: int) -> list[Event]:
        """Wait for at least this many events, then return all, oldest first."""
        store = EventStore(live_settings.events_dir)
        deadline = time.monotonic() + 15
        while len(events := store.recent(10_000)) < minimum:
            if time.monotonic() > deadline:
                raise TimeoutError(f"only {len(events)} of {minimum} events arrived")
            time.sleep(0.1)
        return events[::-1]

    return read


BUSY_POLICIES = """
- name: outside
  mode: enforce
  action: block
  conditions: {arg_matches: {to: {not_domain: connectdevs.dev}}, destination: {not_domain: a.b}}
- {name: secrets, mode: enforce, action: block, conditions: {tags: "secret:*"}}
- {name: dangerous, mode: enforce, action: block, conditions: {risks: "*"}}
- {name: changed, mode: enforce, action: block, conditions: {tool_state: changed}}
- name: pattern
  mode: enforce
  action: block
  conditions: {arg_matches: {text: {matches: "(secret|internal)-[0-9]+$"}}}
"""
"""Policies that make Gatehold look at everything."""
CHAIN_POLICIES = """
- name: sends-after-reads
  mode: enforce
  action: require_approval
  conditions: {sends: possible, after: {tags: "source:*"}}
- name: watch-all-sends
  action: alert
  conditions: {sends: possible, after: {tools: "*"}}
"""
"""The second one looks at every call, because every answer counts."""


def use_policies(settings: Settings, content: str = BUSY_POLICIES) -> None:
    """To be called before Gatehold is started."""
    path = settings.data_dir.parent / "policies.yaml"
    path.write_text(content)
    settings.policies = path


MANY_POLICIES = (
    BUSY_POLICIES
    + CHAIN_POLICIES
    + "".join(
        f"- {{name: tool-{n}, mode: enforce, action: block,"
        f" scope: {{tools: [other_{n}, 'x{n}_*']}},"
        f" conditions: {{arg_matches: {{query: {{matches: '^drop-{n}-[a-z]+$'}}}}}}}}\n"
        for n in range(43)
    )
)
"""50 policies, which are all checked for every call."""


def use_profiles(settings: Settings, agents: list[str], rules: int = 200) -> None:
    """Enforced profiles of ``rules`` rules for these agents, which allow the latency tests' calls.
    To be called before Gatehold is started."""
    directory = settings.data_dir.parent / "profiles"
    directory.mkdir(exist_ok=True)
    lines = [
        "mode: enforce",
        "rules:",
        "  - effect: allow",
        "    tools: [t]",
        "    args: {to: {domain: [connectdevs.dev]}, text: {max_length: 100000}}",
    ]
    for n in range(rules - 1):
        lines += [
            [
                f"  - {{effect: deny, tools: ['danger_{n}*'],"
                f" args: {{path: {{path_prefix: [/srv/{n}]}}}}}}",
                f"  - {{effect: require_approval, tools: [send_{n}],"
                " destinations: ['*.example.com']}",
                f"  - {{effect: allow, tools: ['read_{n}'],"
                " args: {id: {matches: '^[0-9]+$'}}}",
            ][n % 3]
        ]
    for n, agent in enumerate(agents):
        (directory / f"agent-{n}.yaml").write_text(f"agent: {agent}\n" + "\n".join(lines) + "\n")
    settings.profiles = directory
