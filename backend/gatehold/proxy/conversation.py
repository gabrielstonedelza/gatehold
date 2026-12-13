"""Turns raw MCP messages into redacted events.

Two generations of the protocol are in use. Up to 2025-11-25 a client introduces itself once, in
``initialize``. From 2026-07-28 there is no such step, and every request names the client in its
``_meta``. Both are recognised here.

Messages are read as plain JSON, not through the MCP SDK's types: this has to make sense of
whatever is sent, including messages those types would reject.
"""

import hashlib
import json
import re
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from gatehold.events import Direction, Event, new_id
from gatehold.proxy.redact import Redactor

_CLIENT_INFO_META = "io.modelcontextprotocol/clientInfo"
_MAX_PENDING = 10_000
_MAX_NAME = 200
UNREADABLE = "unreadable"
"""Recorded as the method of anything that is not a JSON-RPC message."""


def make_id(name: str, *identity: str) -> str:
    """A readable id that stays the same for the same identity."""
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40] or "unknown"
    digest = hashlib.sha256("\0".join([name, *identity]).encode("utf-8", "replace"))
    return f"{slug}-{digest.hexdigest()[:8]}"


@dataclass(frozen=True)
class Message:
    raw: bytes
    from_agent: bool
    ts: datetime
    clock: float
    """Monotonic seconds, for measuring latency."""


@dataclass
class _Pending:
    method: str
    tool_name: str | None
    clock: float


@dataclass
class Conversation:
    """One agent talking to one server."""

    server_id: str
    host: str
    """Where the agent runs, to tell apart the same client on different machines."""
    client_name: str | None = None
    fallback_name: str = "unknown"
    """Used for as long as the client has not given its name."""
    session_id: str = field(default_factory=new_id)
    parent: "Conversation | None" = None
    _pending: OrderedDict[tuple[bool, str], _Pending] = field(default_factory=OrderedDict)

    @property
    def agent_id(self) -> str:
        known = self.client_name or (self.parent and self.parent.client_name)
        return make_id(known or self.fallback_name, self.host)

    def exchange(self) -> "Conversation":
        """For one HTTP request and its response, where there is no session id: several agents
        may then share this conversation, and use the same message ids at the same time."""
        return Conversation(
            server_id=self.server_id,
            host=self.host,
            fallback_name=self.fallback_name,
            session_id=self.session_id,
            parent=self,
        )

    def observe(self, message: Message) -> list[Event]:
        """Never raises for bad input: a message that cannot be read is still recorded."""
        try:
            decoded = json.loads(message.raw)
            items = decoded if isinstance(decoded, list) else [decoded]
            size = len(message.raw) // max(len(items), 1)
            return [self._event(item, message, size) for item in items]
        except (ValueError, TypeError, RecursionError):
            return [self._build(message, len(message.raw), Direction.REQUEST, UNREADABLE)]

    def _event(self, item: Any, message: Message, size: int) -> Event:
        if not isinstance(item, dict):
            raise TypeError("not a JSON-RPC message")
        redactor = Redactor()
        method = item.get("method")
        if isinstance(method, str):
            params = item.get("params")
            if message.from_agent:
                self._identify(method, params)
            tool = (
                params.get("name") if method == "tools/call" and isinstance(params, dict) else None
            )
            tool = redactor.text(tool)[:_MAX_NAME] if isinstance(tool, str) else None
            method = redactor.text(method)[:_MAX_NAME]
            if "id" in item:
                self._pending[self._key(message.from_agent, item)] = _Pending(
                    method, tool, message.clock
                )
                if len(self._pending) > _MAX_PENDING:
                    self._pending.popitem(last=False)
            args = redactor.json(params) if params is not None else None
            return self._build(
                message, size, Direction.REQUEST, method, tool, args=args, tags=redactor.tags
            )
        if "result" not in item and "error" not in item:
            raise TypeError("not a JSON-RPC message")
        request = self._pending.pop(self._key(not message.from_agent, item), None)
        body = {key: item[key] for key in ("result", "error") if key in item}
        return self._build(
            message,
            size,
            Direction.RESPONSE,
            request.method if request else "unknown",
            request.tool_name if request else None,
            result=redactor.json(body.get("result", body)),
            tags=redactor.tags,
            latency_ms=(message.clock - request.clock) * 1000 if request else None,
        )

    def _identify(self, method: str, params: Any) -> None:
        if not isinstance(params, dict):
            return
        meta = params.get("_meta")
        info = params.get("clientInfo") if method == "initialize" else None
        if info is None and isinstance(meta, dict):
            info = meta.get(_CLIENT_INFO_META)
        if isinstance(info, dict) and isinstance(info.get("name"), str):
            self.client_name = Redactor().text(info["name"])
            if self.parent:
                self.parent.client_name = self.client_name

    @staticmethod
    def _key(from_agent: bool, item: dict[str, Any]) -> tuple[bool, str]:
        # As JSON, because the ids 1 and "1" are different.
        return from_agent, json.dumps(item.get("id"))

    def _build(
        self,
        message: Message,
        size: int,
        direction: Direction,
        method: str,
        tool_name: str | None = None,
        *,
        args: str | None = None,
        result: str | None = None,
        tags: list[str] | None = None,
        latency_ms: float | None = None,
    ) -> Event:
        return Event(
            ts=message.ts,
            session_id=self.session_id,
            agent_id=self.agent_id,
            server_id=self.server_id,
            tool_name=tool_name,
            direction=direction,
            method=method,
            args_redacted=args,
            result_redacted=result,
            bytes_in=0 if message.from_agent else size,
            bytes_out=size if message.from_agent else 0,
            latency_ms=latency_ms,
            sensitivity_tags=tags or [],
        )
