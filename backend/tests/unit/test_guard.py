import json
from typing import Any

import pytest

from gatehold.events import Decision, ServerStatus, Transport
from gatehold.policy.guard import Check, Guard, OnFailure, Snapshot, ToolHashes
from gatehold.policy.model import parse
from gatehold.proxy.conversation import Conversation

BLOCK_DELETE = "{name: no-delete, mode: enforce, action: block, scope: {tools: delete}}"


def conversation() -> Conversation:
    return Conversation(
        server_id="s-1", server_name="s", transport=Transport.STDIO, target="run", host="h"
    )


def snapshot(yaml: str = BLOCK_DELETE, status: str = "unapproved", **tools: Any) -> Snapshot:
    return Snapshot(
        policies=parse(yaml),
        server_status=ServerStatus(status),
        tools={name: ToolHashes(current=c, approved=a) for name, (c, a) in tools.items()},
    )


def message(tool: Any = "delete", request_id: Any = 1, **extra: Any) -> dict[str, Any]:
    params = {"name": tool, "arguments": {}}
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": params, **extra}


def check(raw: Any, state: Snapshot | None = None) -> Check:
    raw = raw if isinstance(raw, bytes) else json.dumps(raw).encode()
    return Guard(lambda _: state or snapshot(), "auto").check(raw, conversation())


def test_blocked_call_gets_an_error_with_the_reason() -> None:
    result = check(message(request_id="abc"))
    assert result.blocked and result.reply
    reply = json.loads(result.reply)
    assert reply["id"] == "abc"
    ref = result.rulings[0].ref
    assert ref
    assert reply["error"] == {
        "code": -32001,
        "message": f"Gatehold blocked this call (policy: no-delete). Reference: {ref}",
        "data": {"policy": "no-delete", "ref": ref},
    }
    assert not check(message("read")).blocked


def test_notifications_are_dropped_without_an_answer() -> None:
    result = check({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "delete"}})
    assert result == Check(result.rulings, blocked=True, reply=None)


def test_a_batch_is_refused_as_a_whole() -> None:
    result = check([message("read", 1), message("delete", 2)])
    assert result.reply
    assert [reply["id"] for reply in json.loads(result.reply)] == [1, 2]
    assert {ruling.decision for ruling in result.rulings} == {Decision.BLOCK}


@pytest.mark.parametrize(
    "raw",
    [
        b'{"id":1,"method":"ping","method":"tools/call","params":{"name":"delete"}}',
        b'{"id":1,"method":"tools/call","params":{"name":"delete","name":"read"}}',
        b'{"id":1,"method":"tools/call","params":{"name":"read","Name":"delete"}}',
        b'{"id":1,"method":"ping","Method":"tools/call","params":{"name":"delete"}}',
        b'{"id":1,"method":"ping","params":\r{"method":"tools/call","params":{"name":"delete"}}\r}',
        b'{"id":1,"method":"tools/call","params":{"name":["delete"]}}',
        b'{"id":1,"method":"tools/call"}',
        b'{"id":1,"method":"tools/call","params":{"name":"read"}} {"id":2}',
        b'"text"',
        b"[[]]",
        b"not json",
        b"\xff\xfe",
        b"[" * 100_000,
    ],
)
def test_messages_with_more_than_one_reading_are_refused(raw: bytes) -> None:
    result = check(raw)
    assert result.blocked and result.reply
    # Without anything to enforce, Gatehold stays out of the way.
    assert not check(raw, snapshot("[]")).blocked
    assert not check(raw, snapshot(BLOCK_DELETE.replace("enforce", "monitor"))).blocked


def test_line_endings_and_large_numbers_are_fine() -> None:
    assert not check(json.dumps(message("read")).encode() + b"\r\n").blocked


def test_nothing_reaches_a_blocked_server() -> None:
    blocked = snapshot("[]", "blocked")
    for method in ("initialize", "tools/list", "tools/call", "resources/read"):
        result = check({"id": 1, "method": method}, blocked)
        assert result.reply and b"blocked the MCP server" in result.reply
    assert check({"method": "notifications/initialized"}, blocked).blocked
    assert check({"id": 1, "result": {}}, blocked).blocked


def test_changed_tools_are_recognised_before_the_server_knows() -> None:
    yaml = "{name: p, mode: enforce, action: block, conditions: {tool_state: changed}}"
    guard = Guard(lambda _: snapshot(yaml, read=("h1", "h1")), "auto")
    here = conversation()
    raw = json.dumps(message("read")).encode()
    assert not guard.check(raw, here).blocked
    here.listed["read"] = "h2"
    assert guard.check(raw, here).blocked


def test_agents_are_known_by_the_name_they_give() -> None:
    yaml = "{name: p, mode: enforce, action: block, scope: {agents: cursor}}"
    guard = Guard(lambda _: snapshot(yaml), "auto")
    here = conversation()
    raw = json.dumps(message("read")).encode()
    assert not guard.check(raw, here).blocked
    hello = {"id": 0, "method": "initialize", "params": {"clientInfo": {"name": "Cursor"}}}
    assert not guard.check(json.dumps(hello).encode(), here).blocked
    assert guard.check(raw, here).blocked


@pytest.mark.parametrize(
    ("on_failure", "before", "blocked"),
    [
        ("auto", BLOCK_DELETE, True),
        ("auto", BLOCK_DELETE.replace("enforce", "monitor"), False),
        ("auto", None, False),
        ("open", BLOCK_DELETE, False),
        ("closed", None, True),
    ],
)
def test_what_happens_when_policies_cannot_be_checked(
    on_failure: OnFailure, before: str | None, blocked: bool
) -> None:
    working = True

    def source(_: str) -> Snapshot:
        if not working or before is None:
            raise RuntimeError
        return snapshot(before)

    guard = Guard(source, on_failure)
    here = conversation()
    guard.check(json.dumps(message("read")).encode(), here)
    working = False
    result = guard.check(json.dumps(message("read")).encode(), here)
    assert result.blocked is blocked
    if blocked:
        assert result.reply and b"cannot check its policies" in result.reply
    # The connection itself stays up.
    assert not guard.check(b'{"id":1,"method":"ping"}', here).blocked
