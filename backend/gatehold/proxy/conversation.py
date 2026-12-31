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
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

from gatehold.engine.analyze import Analysis, Analyzer, default_analyzer
from gatehold.events import (
    Decision,
    Direction,
    Event,
    EventBatch,
    Ruling,
    SessionInfo,
    ToolDefinition,
    ToolList,
    Transport,
    answer_id,
    new_id,
)
from gatehold.policy.caps import Meter
from gatehold.policy.window import Later, Window, fingerprint
from gatehold.proxy.redact import Redactor, to_text

_CLIENT_INFO_META = "io.modelcontextprotocol/clientInfo"
_MAX_PENDING = 10_000
_NOT_CHECKED = Ruling(Decision.ALLOW)
_MAX_NAME = 200
UNREADABLE = "unreadable"
"""Recorded as the method of anything that is not a JSON-RPC message."""


def make_id(name: str, *identity: str) -> str:
    """A readable id that stays the same for the same identity."""
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40] or "unknown"
    digest = hashlib.sha256("\0".join([name, *identity]).encode("utf-8", "replace"))
    return f"{slug}-{digest.hexdigest()[:8]}"


def definition_hash(tool: dict[str, Any]) -> str:
    """Identifies a tool's definition as a server lists it. ``_meta`` is not part of what the
    agent is told."""
    tool = {key: value for key, value in tool.items() if key != "_meta"}
    canonical = json.dumps(tool, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _tools(result: Any) -> list[ToolDefinition]:
    listed = result.get("tools") if isinstance(result, dict) else None
    tools = []
    for tool in listed if isinstance(listed, list) else []:
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
            continue
        desc_hash = definition_hash(tool)
        tool = {key: value for key, value in tool.items() if key != "_meta"}
        safe = Redactor().value(tool)
        schema = safe.pop("inputSchema", None)
        description = safe.pop("description", None)
        tools.append(
            ToolDefinition(
                name=safe.pop("name")[:_MAX_NAME],
                description=description if isinstance(description, str) else "",
                input_schema=schema if isinstance(schema, dict) else {},
                other=safe,
                desc_hash=desc_hash,
            )
        )
    return tools


@dataclass(frozen=True)
class Message:
    raw: bytes
    from_agent: bool
    ts: datetime
    clock: float
    """Monotonic seconds, for measuring latency."""
    rulings: Sequence[Ruling] = ()
    """One for each JSON-RPC message in ``raw``, if policies were checked."""


@dataclass
class _Pending:
    event_id: str
    method: str
    tool_name: str | None
    clock: float
    sources: list[str]
    """Tags of the sensitive sources that the answer will come from."""


@dataclass
class Open:
    """A request that went to the server, and what its answer will be about."""

    tool: str
    arguments: Any
    tags: set[str]
    """Of what it asks for."""
    of: str
    event: str | None = None
    noted: bool = False


@dataclass
class Conversation:
    """One agent talking to one server."""

    server_id: str
    server_name: str
    transport: Transport
    target: str
    """The server's command or URL, redacted."""
    host: str
    """Where the agent runs, to tell apart the same client on different machines."""
    client_name: str | None = None
    fallback_name: str = "unknown"
    """Used for as long as the client has not given its name."""
    session_id: str = field(default_factory=new_id)
    client: str | None = None
    """Identifies the running agent process, where known."""
    workspace: str | None = None
    """The name of the folder that the agent works in, where known."""
    analyzer: Analyzer = field(default_factory=default_analyzer)
    ended_at: datetime | None = None
    listed: dict[str, str] = field(default_factory=dict)
    """The tools that the server has offered here, with the hashes of their definitions."""
    parent: "Conversation | None" = None
    enrolled_as: tuple[str, str] | None = None
    """The agent's id and name from its enrollment token, which win over what it says."""
    enrolled: bool | None = None
    asked_for_tools: set[str] = field(default_factory=set)
    """The ids of the agent's ``tools/list`` requests, as JSON, until they are answered."""
    meter: Meter = field(default_factory=Meter)
    """The calls that went to the server, for usage caps per session."""
    called: set[str] = field(default_factory=set)
    """The ids of tool calls, as JSON, whose results may have to be quarantined."""
    quarantined: dict[str, tuple[str, str]] = field(default_factory=dict)
    """Results that the agent got changed, by id as JSON: the action, and the original's hash."""
    window: Window | Later = field(default_factory=Window)
    """What the agent has read, through this server and others."""
    open: OrderedDict[str, Open] = field(default_factory=OrderedDict)
    """Requests that wait for an answer, by id as JSON."""
    questions: OrderedDict[str, str] = field(default_factory=OrderedDict)
    """What the server asked the agent, by id as JSON."""
    _pending: OrderedDict[tuple[bool, str], _Pending] = field(default_factory=OrderedDict)

    @property
    def notes(self) -> Window:
        if isinstance(self.window, Later):
            self.window = self.window()
        return self.window

    def fingerprint(self, *what: Any) -> str:
        """Without waiting for the window."""
        return fingerprint(self.window.key, *what)

    @property
    def agent_name(self) -> str:
        if self.enrolled_as:
            return self.enrolled_as[1]
        known = self.client_name or (self.parent and self.parent.client_name)
        return known or self.fallback_name

    @property
    def agent_id(self) -> str:
        if self.enrolled_as:
            return self.enrolled_as[0]
        return make_id(self.agent_name, self.host)

    @property
    def info(self) -> SessionInfo:
        return SessionInfo(
            session_id=self.session_id,
            agent_id=self.agent_id,
            agent_name=self.agent_name,
            host=self.host,
            server_id=self.server_id,
            server_name=self.server_name,
            transport=self.transport,
            target=self.target,
            client=self.client,
            workspace=self.workspace,
            ended_at=self.ended_at,
            enrolled=self.enrolled,
        )

    def exchange(self) -> "Conversation":
        """For one HTTP request and its response, where there is no session id: several agents
        may then share this conversation, and use the same message ids at the same time."""
        return replace(
            self, client_name=None, parent=self, _pending=OrderedDict(), open=OrderedDict()
        )

    def observe(self, message: Message) -> EventBatch:
        """Never raises for bad input: a message that cannot be read is still recorded."""
        batch = EventBatch()
        try:
            decoded = json.loads(message.raw)
            items = decoded if isinstance(decoded, list) else [decoded]
            size = len(message.raw) // max(len(items), 1)
            rulings = message.rulings
            if len(rulings) != len(items):
                rulings = [rulings[0] if rulings else _NOT_CHECKED] * len(items)
            batch.events = [
                self._event(item, message, size, batch, ruling)
                for item, ruling in zip(items, rulings, strict=True)
            ]
        except (ValueError, TypeError, RecursionError):
            event = self._build(
                new_id(),
                message,
                len(message.raw),
                Direction.REQUEST,
                UNREADABLE,
                ruling=message.rulings[0] if message.rulings else _NOT_CHECKED,
            )
            batch = EventBatch(events=[event])
        batch.sessions = [self.info]
        return batch

    def _event(
        self, item: Any, message: Message, size: int, batch: EventBatch, ruling: Ruling
    ) -> Event:
        if not isinstance(item, dict):
            raise TypeError("not a JSON-RPC message")
        event_id = ruling.ref or new_id()
        redactor = Redactor()
        method = item.get("method")
        if isinstance(method, str):
            params = item.get("params")
            if message.from_agent:
                self.identify(item)
            tool = (
                params.get("name") if method == "tools/call" and isinstance(params, dict) else None
            )
            tool = redactor.text(tool)[:_MAX_NAME] if isinstance(tool, str) else None
            method = redactor.text(method)[:_MAX_NAME]
            safe = redactor.value(params)
            analysis = Analysis()
            if tool is not None:
                arguments = safe.get("arguments") if isinstance(safe, dict) else None
                analysis = self.analyzer.request(event_id, tool, arguments, redactor)
                batch.signals += analysis.signals
            args = to_text(safe) if params is not None else None
            if "id" in item and ruling.decision is not Decision.BLOCK:
                sources = [tag for tag in analysis.tags if tag.startswith("source:")]
                self._pending[self._key(message.from_agent, item)] = _Pending(
                    event_id, method, tool, message.clock, sources
                )
                if len(self._pending) > _MAX_PENDING:
                    self._pending.popitem(last=False)
            return self._build(
                event_id,
                message,
                size,
                Direction.REQUEST,
                method,
                tool,
                args=args,
                tags=[*ruling.tags, *redactor.tags, *analysis.tags],
                ruling=ruling,
            )
        if "result" not in item and "error" not in item:
            raise TypeError("not a JSON-RPC message")
        request = self._pending.pop(self._key(not message.from_agent, item), None)
        quarantine = (
            self.quarantined.pop(json.dumps(item.get("id")), None)
            if not message.from_agent
            else None
        )
        if request:
            event_id = answer_id(request.event_id)
        body = {key: item[key] for key in ("result", "error") if key in item}
        if request and request.method == "tools/list" and not message.from_agent:
            tools = _tools(item.get("result"))
            self.listed.update({tool.name: tool.desc_hash for tool in tools})
            if tools:
                batch.tool_lists.append(
                    ToolList(ts=message.ts, server_id=self.server_id, tools=tools)
                )
        safe = redactor.value(body.get("result", body))
        tool_name = request.tool_name if request else None
        analysis = Analysis()
        # Tool definitions are examined by the engine, which knows what they were before.
        if not message.from_agent and not (request and request.method == "tools/list"):
            analysis = self.analyzer.result(event_id, tool_name, safe, redactor)
            batch.signals += analysis.signals
            failed = "error" in item or (isinstance(safe, dict) and safe.get("isError") is True)
            if request and not failed:
                analysis.tags += request.sources
        return self._build(
            event_id,
            message,
            size,
            Direction.RESPONSE,
            request.method if request else "unknown",
            tool_name,
            result=to_text(safe),
            ruling=replace(ruling, ref=None),
            tags=[*redactor.tags, *analysis.tags],
            latency_ms=(message.clock - request.clock) * 1000 if request else None,
            quarantine=quarantine,
        )

    def identify(self, item: dict[str, Any]) -> None:
        """Note the client's name, if this message gives it."""
        method, params = item.get("method"), item.get("params")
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
        event_id: str,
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
        ruling: Ruling = _NOT_CHECKED,
        quarantine: tuple[str, str] | None = None,
    ) -> Event:
        tags = list(tags or [])
        if ruling.policy:
            tags.append(f"policy:{ruling.policy}")
        return Event(
            id=event_id,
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
            policy_decision=ruling.decision,
            sensitivity_tags=tags,
            profile_decision=ruling.profile_decision,
            matched_rule_id=ruling.matched_rule_id,
            grant_id=ruling.grant_id,
            approval_request_id=ruling.approval_request_id,
            cap_triggered=ruling.cap_triggered,
            quarantine_action=quarantine[0] if quarantine else None,
            quarantine_hash=quarantine[1] if quarantine else None,
        )
