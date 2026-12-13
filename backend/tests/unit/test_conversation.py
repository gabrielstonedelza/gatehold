import json
from datetime import UTC, datetime
from typing import Any

import pytest

from gatehold.events import Direction, Event, Transport
from gatehold.proxy.conversation import UNREADABLE, Conversation, Message
from gatehold.proxy.http import MAX_RECORDED_BYTES, _EventStream
from gatehold.proxy.stdio import server_name


def observe(
    conversation: Conversation, message: Any, *, from_agent: bool = True, clock: float = 0
) -> list[Event]:
    raw = message if isinstance(message, bytes) else json.dumps(message).encode()
    return conversation.observe(Message(raw, from_agent, datetime.now(UTC), clock)).events


@pytest.fixture
def conversation() -> Conversation:
    return Conversation(
        server_id="server",
        server_name="server",
        transport=Transport.STDIO,
        target="run",
        host="host",
    )


def call(message_id: Any, tool: str = "t") -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": message_id, "method": "tools/call", "params": {"name": tool}}


def test_responses_are_matched_by_id_and_side(conversation: Conversation) -> None:
    observe(conversation, call(1, "number"), clock=1)
    observe(conversation, call("1", "string"), clock=2)
    ask = {"jsonrpc": "2.0", "id": 1, "method": "sampling/createMessage", "params": {}}
    observe(conversation, ask, from_agent=False, clock=3)

    (string,) = observe(conversation, {"id": "1", "result": {}}, from_agent=False, clock=4)
    (number,) = observe(conversation, {"id": 1, "error": {"code": 1}}, from_agent=False, clock=4)
    (answer,) = observe(conversation, {"id": 1, "result": {}}, from_agent=True, clock=5)
    assert (string.tool_name, string.latency_ms) == ("string", 2000)
    assert (number.tool_name, number.latency_ms) == ("number", 3000)
    assert number.result_redacted == '{"error":{"code":1}}'
    assert (answer.method, answer.direction) == ("sampling/createMessage", Direction.RESPONSE)


def test_exchanges_do_not_mix_but_share_the_client(conversation: Conversation) -> None:
    first, second = conversation.exchange(), conversation.exchange()
    observe(first, call(1, "one"))
    observe(second, call(1, "two"))
    assert observe(first, {"id": 1, "result": {}}, from_agent=False)[0].tool_name == "one"
    assert observe(second, {"id": 1, "result": {}}, from_agent=False)[0].tool_name == "two"
    hello = {"id": 0, "method": "initialize", "params": {"clientInfo": {"name": "Cursor"}}}
    observe(first, hello)
    assert observe(second, call(2))[0].agent_id.startswith("cursor-")


def test_batches_are_split(conversation: Conversation) -> None:
    assert [e.tool_name for e in observe(conversation, [call(1, "a"), call(2, "b")])] == ["a", "b"]


@pytest.mark.parametrize(
    "raw",
    [b"hello", b"\xff", b"1", b'{"id": 1}', b"[" * 100_000, b'{"a":' * 100_000, b'[{"id":1},2]'],
)
def test_unreadable_messages_leave_a_trace_without_content(
    conversation: Conversation, raw: bytes
) -> None:
    (event,) = observe(conversation, raw)
    assert event.method == UNREADABLE
    assert event.bytes_out == len(raw)
    assert event.args_redacted is None


@pytest.mark.parametrize("name", ["\ud800", "../../x", "", "x" * 10_000, "名前"])
def test_hostile_names_are_recorded_safely(conversation: Conversation, name: str) -> None:
    hello = {"id": 0, "method": "initialize", "params": {"clientInfo": {"name": name}}}
    (event,) = observe(conversation, hello)
    event.model_dump_json()
    (event,) = observe(conversation, call(1, name))
    event.model_dump_json()
    assert len(event.tool_name or "") <= 200


def test_event_stream_is_split_however_it_arrives() -> None:
    stream = b'event: message\r\ndata: {"a":\r\ndata: 1}\r\n\r\n: ping\n\ndata:\n\ndata: 2\n\n'
    for size in (1, 3, 1000):
        reader = _EventStream()
        chunks = [stream[i : i + size] for i in range(0, len(stream), size)]
        assert [m for chunk in chunks for m in reader.feed(chunk)] == [b'{"a":\n1}', b"2"]


def test_an_oversized_stream_message_leaves_a_trace() -> None:
    reader = _EventStream()
    assert reader.feed(b"data: " + b"x" * MAX_RECORDED_BYTES) == []
    assert reader.feed(b"xxx\n\ndata: next\n\n") == [b"(too large)", b"next"]


@pytest.mark.parametrize(
    ("command", "name"),
    [
        ("npx -y @modelcontextprotocol/server-filesystem@1.2 /home", "server-filesystem"),
        ("uvx mcp-server-git", "mcp-server-git"),
        ("uv run server.py", "server.py"),
        ("/usr/local/bin/github-mcp stdio", "github-mcp"),
        ("python3 -m my_server", "my_server"),
    ],
)
def test_server_name_is_guessed_from_the_command(command: str, name: str) -> None:
    assert server_name(command.split()) == name
