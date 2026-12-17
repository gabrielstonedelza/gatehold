import statistics
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from typing import Any

import anyio
import httpx2
from mcp.client.client import Client
from mcp_types import Implementation
from pydantic import AnyHttpUrl

from gatehold.config import Settings
from gatehold.events import Direction
from tests.integration.conftest import MANY_POLICIES, EventReader, use_policies, use_profiles

Run = Callable[[Settings], None]


def with_server(settings: Settings, port: int) -> Settings:
    url = AnyHttpUrl(f"http://127.0.0.1:{port}/mcp")
    return settings.model_copy(update={"servers": {"tools": url}})


def test_agent_works_normally_and_is_recorded(
    live_settings: Settings,
    upstream_port: int,
    run_gatehold: Run,
    stored_events: EventReader,
    mode: str,
) -> None:
    run_gatehold(with_server(live_settings, upstream_port))

    async def use_tools(name: str) -> None:
        async with Client(
            f"{live_settings.local_url}/mcp/tools",
            mode=mode,
            client_info=Implementation(name=name, version="1"),
        ) as client:
            assert len((await client.list_tools()).tools) == 2
            result = await client.call_tool("echo", {"text": f"from {name}"})
            assert f"from {name}" in result.model_dump_json()

    async def both() -> None:
        async with anyio.create_task_group() as group:
            group.start_soon(use_tools, "Agent One")
            group.start_soon(use_tools, "Agent Two")

    anyio.run(both)
    events = stored_events(8)
    for name in ("one", "two"):
        mine = [e for e in events if e.agent_id.startswith(f"agent-{name}-")]
        calls = [e for e in mine if e.method == "tools/call"]
        assert [(e.direction, e.tool_name) for e in calls] == [
            (Direction.REQUEST, "echo"),
            (Direction.RESPONSE, "echo"),
        ]
        assert calls[0].args_redacted and f"from Agent {name.title()}" in calls[0].args_redacted
        assert calls[1].result_redacted and f"from Agent {name.title()}" in calls[1].result_redacted
        assert calls[1].latency_ms is not None
    assert {e.server_id for e in events if e.server_id.startswith("tools-")}


class Upstream(BaseHTTPRequestHandler):
    """Reports the headers it was sent, and misbehaves in ways a real server might."""

    seen: list[dict[str, str]]

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers["Content-Length"]))
        self.seen.append({k.lower(): v for k, v in self.headers.items()})
        body = b'{"jsonrpc":"2.0","id":1,"result":{}}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Set-Cookie", "a=1")
        self.send_header("Set-Cookie", "b=2")
        self.send_header("Mcp-Session-Id", "raw-session-id")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


@contextmanager
def fake_upstream() -> Iterator[tuple[int, list[dict[str, str]]]]:
    handler = type("Handler", (Upstream,), {"seen": []})
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        Thread(target=server.serve_forever).start()
        try:
            yield server.server_address[1], handler.seen  # type: ignore[attr-defined]
        finally:
            server.shutdown()


CALL = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "t"}}


def test_headers_pass_through_and_agents_stay_separate(
    live_settings: Settings, run_gatehold: Run, stored_events: EventReader
) -> None:
    with fake_upstream() as (port, seen):
        run_gatehold(with_server(live_settings, port))
        url = f"{live_settings.local_url}/mcp/tools"
        headers = {"Authorization": "Bearer agent-one", "Connection": "x-hop", "X-Hop": "1"}
        first = httpx2.post(url, json=CALL, headers=headers)
        httpx2.post(url, json=CALL)
    assert first.headers.get_list("set-cookie") == ["a=1", "b=2"]
    assert first.headers["mcp-session-id"] == "raw-session-id"
    assert seen[0]["authorization"] == "Bearer agent-one"
    assert seen[0]["host"] == f"127.0.0.1:{port}"
    assert "x-hop" not in seen[0]
    assert "authorization" not in seen[1]
    assert "cookie" not in seen[1]
    # Session ids are credentials, so they are not stored.
    assert all(event.session_id != "raw-session-id" for event in stored_events(4))


def test_enrolled_agents_are_known_by_their_token(
    live_settings: Settings, run_gatehold: Run, stored_events: EventReader
) -> None:
    with fake_upstream() as (port, seen):
        settings = with_server(live_settings, port)
        settings.unenrolled_clients = "block"
        run_gatehold(settings)
        admin = {"Authorization": f"Bearer {settings.load_admin_token()}"}
        api = f"{settings.local_url}/api"
        made = httpx2.post(f"{api}/enrollment", json={"agent_name": "billing-bot"}, headers=admin)
        url = f"{settings.local_url}/mcp/tools"
        refused = httpx2.post(url, json=CALL)
        assert refused.status_code == 401 and "enrollment token" in refused.text
        wrong = httpx2.post(url, json=CALL, headers={"X-Gatehold-Enrollment": "gae_wrong"})
        assert wrong.status_code == 401
        assert not seen
        token = {"X-Gatehold-Enrollment": made.json()["secret"], "User-Agent": "cursor/1.0"}
        assert httpx2.post(url, json=CALL, headers=token).status_code == 200
        assert "x-gatehold-enrollment" not in seen[0]
        (event,) = stored_events(2)[:1]
        (agent,) = httpx2.get(f"{api}/agents", headers=admin).json()
    assert agent["name"] == "billing-bot" and agent["enrolled"] is True
    assert event.agent_id == agent["id"]


def test_websites_cannot_use_the_proxy(live_settings: Settings, run_gatehold: Run) -> None:
    with fake_upstream() as (port, seen):
        run_gatehold(with_server(live_settings, port))
        url = f"{live_settings.local_url}/mcp/tools"
        for origin in ("https://evil.example", "null"):
            assert httpx2.post(url, json=CALL, headers={"Origin": origin}).status_code == 403
        assert not seen
        local = {"Origin": "http://localhost:6274"}
        assert httpx2.post(url, json=CALL, headers=local).status_code == 200


def test_unknown_and_unreachable_servers(
    live_settings: Settings, run_gatehold: Run, stored_events: EventReader
) -> None:
    run_gatehold(with_server(live_settings, 1))  # nothing listens on port 1
    assert httpx2.post(f"{live_settings.local_url}/mcp/other", json=CALL).status_code == 404
    response = httpx2.post(f"{live_settings.local_url}/mcp/tools", json=CALL)
    assert response.status_code == 502
    assert "could not reach the MCP server 'tools'" in response.json()["error"]["message"]
    assert stored_events(1)[0].tool_name == "t"


def test_added_latency_is_within_budget(live_settings: Settings, run_gatehold: Run) -> None:
    arguments = {"to": "ama@connectdevs.dev", "text": "Some ordinary words. " * 1000}
    call = {**CALL, "params": {"name": "t", "arguments": arguments}}

    def p95(url: str) -> float:
        times = []
        with httpx2.Client() as client:
            for _ in range(400):
                start = time.perf_counter()
                assert "error" not in client.post(url, json=call).json()
                times.append((time.perf_counter() - start) * 1000)
        return statistics.quantiles(times[20:], n=20)[-1]

    # As busy as the addendum's budget assumes: 200 profile rules and 50 policies.
    use_policies(live_settings, MANY_POLICIES)
    use_profiles(live_settings, ["python-httpx2"])
    with fake_upstream() as (port, _):
        run_gatehold(with_server(live_settings, port))
        direct = p95(f"http://127.0.0.1:{port}/mcp")
        proxied = p95(f"{live_settings.local_url}/mcp/tools")
        other = {**CALL, "params": {"name": "other", "arguments": {}}}
        refused = httpx2.post(f"{live_settings.local_url}/mcp/tools", json=other).json()
        assert "does not allow" in refused["error"]["message"]  # the profile was applied
    print(f"\nHTTP p95: direct {direct:.2f} ms, through Gatehold {proxied:.2f} ms")
    assert proxied - direct < 15
