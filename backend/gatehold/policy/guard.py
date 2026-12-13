"""Decides about messages on their way from an agent to a server, before they are passed on."""

import json
import threading
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from typing import Any, Literal

import structlog
from pydantic import BaseModel

from gatehold.engine.analyze import Analysis
from gatehold.events import Decision, Ruling, ServerStatus, client_type
from gatehold.policy.model import ALLOWED, Call, Policy, ToolState, agent_names, decide
from gatehold.proxy.conversation import Conversation
from gatehold.proxy.redact import Redactor

log = structlog.get_logger(__name__)

BLOCKED_CODE = -32001
"""In the range that JSON-RPC leaves to implementations."""

OnFailure = Literal["auto", "open", "closed"]

_ENVELOPE = {"jsonrpc", "id", "method", "params", "result", "error"}
_CALL = {"name", "arguments", "_meta"}


class ToolHashes(BaseModel):
    current: str
    approved: str | None = None
    """Not set, and left out when sent to wrappers, if the tool was never approved."""


class Snapshot(BaseModel):
    """Everything needed to decide about the calls to one server."""

    policies: list[Policy]
    server_status: ServerStatus
    tools: dict[str, ToolHashes]

    @property
    def enforcing(self) -> bool:
        return self.server_status is ServerStatus.BLOCKED or any(p.enforces for p in self.policies)

    @property
    def idle(self) -> bool:
        return self.server_status is not ServerStatus.BLOCKED and not any(
            policy.enabled for policy in self.policies
        )


Source = Callable[[str], Snapshot]
"""Returns what is in force for a server, by id. Raises if that is not known."""


class _AmbiguousError(ValueError):
    """Different programs could understand the message differently."""


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _AmbiguousError
    return result


def _read(raw: bytes) -> list[dict[str, Any]]:
    """The messages in ``raw``, if there is only one way to read them. A server might use another
    of two values with the same key, ignore the case of keys, or end a line at a carriage
    return."""
    if b"\r" in raw.strip():
        raise _AmbiguousError
    decoded = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    items = decoded if isinstance(decoded, list) else [decoded]
    for item in items:
        if not isinstance(item, dict):
            raise _AmbiguousError
        _check_keys(item, _ENVELOPE)
        if item.get("method") == "tools/call":
            params = item.get("params")
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                raise _AmbiguousError
            _check_keys(params, _CALL)
    return items


def _check_keys(value: dict[str, Any], known: set[str]) -> None:
    if any(key not in known and key.lower() in known for key in value):
        raise _AmbiguousError


@dataclass(frozen=True)
class Check:
    rulings: tuple[Ruling, ...] = ()
    blocked: bool = False
    reply: bytes | None = None
    """What the agent gets in place of an answer. Nothing if it was not waiting for one."""


PASS = Check()


def _error(request_id: Any, message: str, policy: str | None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": BLOCKED_CODE, "message": message}
    if policy:
        error["data"] = {"policy": policy}
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def _refuse(items: list[dict[str, Any]], rulings: list[Ruling]) -> Check:
    """Messages that were sent together are refused together."""
    first = next(ruling for ruling in rulings if ruling.decision is Decision.BLOCK)
    errors = [
        _error(item["id"], ruling.message or f"Not sent. {first.message}", ruling.policy)
        for item, ruling in zip(items, rulings, strict=True)
        if "method" in item and "id" in item
    ]
    blocked = [
        ruling if ruling.decision is Decision.BLOCK else Ruling(Decision.BLOCK, first.policy)
        for ruling in rulings
    ]
    reply = json.dumps(errors if len(items) > 1 else errors[0]).encode() if errors else None
    return Check(tuple(blocked), blocked=True, reply=reply)


class Guard:
    def __init__(self, source: Source, on_failure: OnFailure) -> None:
        self._source = source
        self._on_failure = on_failure
        self._was_enforcing = False
        self._failing = False
        self._lock = threading.Lock()

    def check(self, raw: bytes, conversation: Conversation) -> Check:
        try:
            snapshot = self._source(conversation.server_id)
            self._was_enforcing = snapshot.enforcing
            check = PASS if snapshot.idle else self._check(raw, conversation, snapshot)
        except Exception as error:
            return self._failed(raw, error)
        if self._failing:
            self._failing = False
            log.info("policies_checked_again")
        return check

    def blocks_server(self, server_id: str) -> bool:
        try:
            return self._source(server_id).server_status is ServerStatus.BLOCKED
        except Exception:
            return False  # calls are still decided by ``check``

    def _check(self, raw: bytes, conversation: Conversation, snapshot: Snapshot) -> Check:
        refusal = f"Gatehold blocked the MCP server '{conversation.server_name}'."
        try:
            items = _read(raw)
        except (ValueError, RecursionError):
            if not snapshot.enforcing:
                return PASS
            message = (
                refusal
                if snapshot.server_status is ServerStatus.BLOCKED
                else "Gatehold blocked a message that it could not read reliably."
            )
            return Check(
                (Ruling(Decision.BLOCK, None, message),),
                blocked=True,
                reply=json.dumps(_error(None, message, None)).encode(),
            )
        if not items:
            return PASS
        if snapshot.server_status is ServerStatus.BLOCKED:
            return _refuse(items, [Ruling(Decision.BLOCK, None, refusal)] * len(items))
        rulings = [self._rule(item, conversation, snapshot) for item in items]
        if any(ruling.decision is Decision.BLOCK for ruling in rulings):
            return _refuse(items, rulings)
        return Check(tuple(rulings))

    @staticmethod
    def _rule(item: dict[str, Any], conversation: Conversation, snapshot: Snapshot) -> Ruling:
        conversation.identify(item)
        if item.get("method") != "tools/call":
            return ALLOWED
        params = item["params"]
        tool, arguments = params["name"], params.get("arguments")

        hashes = snapshot.tools.get(tool)
        # What this agent was last told, which the server may not have heard of yet.
        current = conversation.listed.get(tool) or (hashes and hashes.current)
        if hashes is None or hashes.approved is None:
            state = ToolState.NEW
        else:
            state = ToolState.APPROVED if hashes.approved == current else ToolState.CHANGED

        name = conversation.agent_name
        call = Call(
            agent=agent_names(name, client_type(name).value, conversation.agent_id),
            server=frozenset({conversation.server_name.lower(), conversation.server_id.lower()}),
            tool=tool,
            arguments=arguments,
            server_status=snapshot.server_status,
            tool_state=state,
            examine=partial(examine, conversation, tool, arguments),
        )
        return decide(snapshot.policies, call)

    def _failed(self, raw: bytes, error: Exception) -> Check:
        closed = self._on_failure == "closed" or (
            self._on_failure == "auto" and self._was_enforcing
        )
        with self._lock:
            first, self._failing = not self._failing, True
        if first:
            log.error(
                "POLICIES_NOT_CHECKED",
                problem=type(error).__name__,
                effect="all tool calls are blocked"
                if closed
                else "tool calls go through unchecked",
            )
        if not closed:
            return PASS
        message = "Gatehold blocked this call because it cannot check its policies right now."
        ruling = Ruling(Decision.BLOCK, None, message)
        try:
            items = _read(raw)
        except (ValueError, RecursionError):
            reply = json.dumps(_error(None, message, None)).encode()
            return Check((ruling,), blocked=True, reply=reply)
        if not any(item.get("method") == "tools/call" for item in items):
            return PASS
        return _refuse(items, [ruling] * len(items))


def examine(conversation: Conversation, tool: str, arguments: Any) -> tuple[Analysis, bool]:
    redactor = Redactor()
    safe = redactor.value(arguments)
    analysis = conversation.analyzer.request("", tool, safe, redactor)
    analysis.tags = [*redactor.tags, *analysis.tags]
    return analysis, redactor.partial
