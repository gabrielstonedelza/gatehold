"""Policies that hold a send after a read, for servers that agents reach over HTTP."""

import json
import os
import socket
import subprocess
import sys
import textwrap
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from typing import Any

import httpx2
import pytest
from pydantic import AnyHttpUrl

from gatehold.config import Settings
from gatehold.policy.processes import _owner_lsof, _owner_macos, one_process, window_behind
from gatehold.store.events import EventStore
from tests.integration.conftest import KNOWN_AGENTS, EventReader, use_policies
from tests.integration.test_chain import POLICY, READ, SEND, wrapped

Run = Callable[[Settings], None]


class Upstream(BaseHTTPRequestHandler):
    """Answers as a stream, in two pieces with a pause, if the tool is called so."""

    session: str | None = None
    got: list[dict[str, Any]]

    def do_POST(self) -> None:
        call = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.got.append(call)
        text = call.get("params", {}).get("arguments", {}).get("answer", "A=1")
        answer = {"jsonrpc": "2.0", "id": call.get("id")}
        body = json.dumps({**answer, "result": {"content": [{"type": "text", "text": text}]}})
        streamed = call.get("params", {}).get("name", "").endswith("_slowly")
        content = f"data: {body}\n\n" if streamed else body
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if streamed else "application/json")
        self.send_header("Content-Length", str(len(content)))
        if self.session:
            self.send_header("Mcp-Session-Id", self.session)
        self.end_headers()
        half = len(content) // 2
        for part in (content[:half], content[half:]):
            self.wfile.write(part.encode())
            self.wfile.flush()
            if streamed:
                time.sleep(0.05)

    def log_message(self, *args: Any) -> None:
        pass


@contextmanager
def upstream(session: str | None = None) -> Iterator[tuple[int, list[dict[str, Any]]]]:
    handler = type("Handler", (Upstream,), {"got": [], "session": session})
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        Thread(target=server.serve_forever).start()
        try:
            yield server.server_address[1], handler.got  # type: ignore[attr-defined]
        finally:
            server.shutdown()


def with_servers(settings: Settings, port: int) -> Settings:
    url = AnyHttpUrl(f"http://127.0.0.1:{port}/mcp")
    return settings.model_copy(update={"servers": {"files": url, "mail": url}})


def call(
    settings: Settings, server: str, tool: str, arguments: Any, /, **headers: str
) -> dict[str, Any]:
    params = {"name": tool, "arguments": arguments}
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    url = f"{settings.local_url}/mcp/{server}"
    text = httpx2.post(url, json=message, headers=headers).text
    found: dict[str, Any] = json.loads(text.removeprefix("data: "))
    return found


def held(answer: dict[str, Any]) -> bool:
    return "no-sends-after-reads" in answer.get("error", {}).get("message", "")


@pytest.mark.parametrize("read", ["read_file", "read_file_slowly"])
def test_a_send_to_a_remote_server_is_stopped(
    live_settings: Settings, run_gatehold: Run, read: str
) -> None:
    use_policies(live_settings, POLICY)
    with upstream() as (port, got):
        run_gatehold(with_servers(live_settings, port))
        assert "result" in call(live_settings, "mail", *SEND)
        assert "result" in call(live_settings, "files", read, READ[1])
        assert held(call(live_settings, "mail", *SEND))
        assert [one["params"]["name"] for one in got] == ["send_email", read]


@pytest.mark.parametrize("read", ["status", "status_slowly"])
def test_what_an_answer_says_counts_too(
    live_settings: Settings, run_gatehold: Run, read: str
) -> None:
    use_policies(live_settings, POLICY)
    secrets = "DB_PASSWORD=h7Gk2Lq9pX\nADMIN_PASSWORD=zX81mQpe99" + "\nx" * 30_000
    with upstream() as (port, _):
        run_gatehold(with_servers(live_settings, port))
        answer = call(live_settings, "files", read, {"answer": secrets})
        assert answer["result"]["content"][0]["text"] == secrets  # it arrives as it was
        assert held(call(live_settings, "mail", *SEND))


def test_local_and_remote_servers_share_a_window(
    live_settings: Settings, run_gatehold: Run
) -> None:
    use_policies(live_settings, POLICY)
    with upstream() as (port, _):
        run_gatehold(with_servers(live_settings, port))
        with wrapped(("files",)) as (files,):
            assert "result" in call(live_settings, "mail", *SEND)
            assert files.call(*READ) == "sent"
            assert held(call(live_settings, "mail", *SEND))


ELSEWHERE = """
import json, sys, urllib.request
url, message = sys.argv[1:]
headers = {"Content-Type": "application/json", "User-Agent": "same/1"}
request = urllib.request.Request(url, message.encode(), headers)
print(urllib.request.urlopen(request).read().decode())
"""


def test_another_window_of_the_same_agent_is_not_held(
    live_settings: Settings, run_gatehold: Run
) -> None:
    use_policies(live_settings, POLICY)
    params = {"name": SEND[0], "arguments": SEND[1]}
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    with upstream() as (port, _):
        run_gatehold(with_servers(live_settings, port))
        call(live_settings, "files", *READ, **{"User-Agent": "same/1"})
        url = f"{live_settings.local_url}/mcp/mail"
        command = [sys.executable, "-c", textwrap.dedent(ELSEWHERE), url, json.dumps(message)]
        done = subprocess.run(command, capture_output=True, text=True, check=True)  # noqa: S603
        assert "result" in json.loads(done.stdout)
        assert held(call(live_settings, "mail", *SEND, **{"User-Agent": "same/1"}))


@pytest.mark.parametrize("session", [None, "one-session"])
def test_from_another_computer_it_is_held(
    live_settings: Settings, run_gatehold: Run, session: str | None
) -> None:
    """Nobody can tell which window it is, and so not what it read. It is the same if Gatehold runs
    in Docker."""
    use_policies(live_settings, POLICY)
    headers = {"X-Forwarded-For": "203.0.113.9"}
    with upstream(session) as (port, got):
        run_gatehold(with_servers(live_settings, port))
        assert held(call(live_settings, "mail", *SEND, **headers))
        assert not got


@pytest.mark.parametrize("session", [None, "one-session"])
def test_from_another_computer_it_is_reported(
    live_settings: Settings, run_gatehold: Run, stored_events: EventReader, session: str | None
) -> None:
    """The same with a policy that only watches."""
    use_policies(live_settings, POLICY.replace("enforce", "monitor"))
    headers = {"X-Forwarded-For": "203.0.113.9"}  # as a proxy on this computer says it
    with upstream(session) as (port, _):
        run_gatehold(with_servers(live_settings, port))
        call(live_settings, "files", *READ, **headers)
        assert "result" in call(live_settings, "mail", *SEND, **headers)
        sent = [event for event in stored_events(4) if event.tool_name == SEND[0]]
        (asked,) = [event for event in sent if event.direction == "request"]
        assert asked.policy_decision == "alert"
        assert "policy:no-sends-after-reads" in asked.sensitivity_tags
        # What a trial counts, before somebody enforces it.
        store = EventStore(live_settings.events_dir)
        assert store.query_calls(limit=1, tag="policy:no-sends-after-reads").total == 2


def test_a_question_of_the_server_gets_an_answer_in_any_case(
    live_settings: Settings, run_gatehold: Run
) -> None:
    use_policies(live_settings, POLICY.replace("likely", "possible"))
    question = {"jsonrpc": "2.0", "id": 7, "method": "sampling/createMessage", "params": {}}
    with upstream("s") as (port, got):
        run_gatehold(with_servers(live_settings, port))
        session = {"Mcp-Session-Id": "s"}
        call(live_settings, "files", *READ, **session)

        def ask(self: Upstream) -> None:
            content = f"data: {json.dumps(question)}\n\n".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        Upstream.do_GET = ask  # type: ignore[attr-defined]
        url = f"{live_settings.local_url}/mcp/files"
        assert "sampling" in httpx2.get(url, headers=session).text
        answer = {"jsonrpc": "2.0", "id": 7, "result": {"content": {"type": "text", "text": "A=1"}}}
        assert httpx2.post(url, json=answer, headers=session).status_code == 202
    assert got[-1]["id"] == 7 and "result" not in got[-1] and "error" in got[-1]


def test_who_opened_a_connection() -> None:
    with socket.create_server(("127.0.0.1", 0)) as server:
        with socket.create_connection(server.getsockname()) as client:
            port = client.getsockname()[1]
            to = server.getsockname()[1]
            found = window_behind(port, to, json.loads(KNOWN_AGENTS))
            if sys.platform == "darwin":  # the quick way, and what it falls back to
                assert _owner_macos(port, to) == _owner_lsof(port, to) == os.getpid()
        me = one_process(os.getpid())
        assert found and me and found.pid == os.getpid() and found.started == me.started
    assert window_behind(1, 1) is None


CONNECT = """
import socket, sys
for to in sys.argv[2:]:
    client = socket.socket()
    client.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    client.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    client.bind(("127.0.0.1", int(sys.argv[1])))
    client.connect(("127.0.0.1", int(to)))
    client.recv(1)
    client.close()
"""


def test_connections_from_the_same_port_are_told_apart() -> None:
    """A port can have several at once, to different servers and of different programs."""
    known = json.loads(KNOWN_AGENTS)
    command = [sys.executable, "-c", CONNECT]
    with (
        socket.create_server(("127.0.0.1", 0)) as one,
        socket.create_server(("127.0.0.1", 0)) as two,
    ):
        with socket.create_server(("127.0.0.1", 0)) as free:
            port = free.getsockname()[1]
        servers = [one, two]
        ports = [server.getsockname()[1] for server in servers]
        programs = [subprocess.Popen([*command, str(port), str(to)]) for to in ports]  # noqa: S603
        accepted = [server.accept()[0] for server in servers]
        try:
            for program, to in zip(programs, ports, strict=True):
                found = window_behind(port, to, known)
                assert found and found.pid == program.pid
        finally:
            for connection in accepted:
                connection.close()
            assert [program.wait(10) for program in programs] == [0, 0]


def test_a_finished_connection_hides_no_other() -> None:
    known = json.loads(KNOWN_AGENTS)
    with (
        socket.create_server(("127.0.0.1", 0)) as one,
        socket.create_server(("127.0.0.1", 0)) as two,
    ):
        for first, then in ((one, two), (two, one)):  # whichever the system lists first
            with socket.create_server(("127.0.0.1", 0)) as free:
                port = free.getsockname()[1]
            order = [str(server.getsockname()[1]) for server in (first, then)]
            command = [sys.executable, "-c", CONNECT, str(port), *order]
            with subprocess.Popen(command) as program:  # noqa: S603
                before = first.accept()[0]
                before.send(b"x")  # the program closes first, so its end lingers
                with then.accept()[0] as now:
                    before.close()
                    found = window_behind(port, int(order[1]), known)
                    now.send(b"x")
            assert found and found.pid == program.pid
