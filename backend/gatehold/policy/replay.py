"""Tries out policies on calls that were recorded."""

import json
from collections.abc import Iterable, Iterator
from datetime import datetime
from itertools import batched

from pydantic import BaseModel
from sqlmodel import Session as DbSession
from sqlmodel import select

from gatehold.control import Effect
from gatehold.engine.analyze import Analysis, Analyzer
from gatehold.events import Decision, Direction, Event, PolicyMode, ServerStatus
from gatehold.policy.model import Call, Policy, ToolState, agent_names, decide
from gatehold.policy.profile import Profile
from gatehold.proxy.redact import PARTIAL_TAG, Redactor
from gatehold.store.models import Agent, McpServer, Tool
from gatehold.store.store import Store

MAX_CALLS = 20_000
MAX_SAMPLES = 20


class Sample(BaseModel):
    event_id: str
    ts: datetime
    agent: str
    server: str
    tool: str
    arguments: str
    policy: str


class PolicyResult(BaseModel):
    policy: str
    decided: int
    """Calls for which this policy would have been the one that counted."""


class TestResult(BaseModel):
    __test__ = False  # not a test class, whatever pytest thinks of the name

    calls: int
    blocked: int
    alerted: int
    held: int = 0
    """Calls that would have waited for a person's approval."""
    not_checked: int
    """Calls with arguments too long to have been recorded completely."""
    truncated: bool
    """Whether there were older calls that were left out."""
    policies: list[PolicyResult]
    samples: list[Sample]
    """The newest calls that would have been blocked."""


def _arguments(event: Event) -> object:
    params = json.loads(event.args_redacted or "{}")
    return params.get("arguments") if isinstance(params, dict) else None


class _Inventory:
    """Servers and tools as they are known now, not as they were at the time of the call."""

    def __init__(self, store: Store) -> None:
        with DbSession(store.database) as db:
            self.agents = {agent.id: agent for agent in db.exec(select(Agent))}
            self.servers = {server.id: server for server in db.exec(select(McpServer))}
            self.tools = {(tool.server_id, tool.name): tool for tool in db.exec(select(Tool))}

    def tool_state(self, event: Event) -> ToolState:
        tool = self.tools.get((event.server_id, event.tool_name or ""))
        if tool is None or tool.approved_hash is None:
            return ToolState.NEW
        return ToolState.APPROVED if tool.approved_hash == tool.desc_hash else ToolState.CHANGED


def _calls(
    store: Store, analyzer: Analyzer, inventory: _Inventory, ids: list[tuple[str, datetime, str]]
) -> Iterator[tuple[Event, Call | None]]:
    for some in batched(ids, 500):
        for event in store.events.load(some):
            try:
                arguments = _arguments(event)
            except ValueError:  # cut off when it was stored
                yield event, None
                continue

            def examine(
                event: Event = event, arguments: object = arguments
            ) -> tuple[Analysis, bool]:
                found = analyzer.request(event.id, event.tool_name or "", arguments, Redactor())
                # The secrets themselves are gone, but what they were was noted.
                found.tags = [*event.sensitivity_tags, *found.tags]
                return found, PARTIAL_TAG in event.sensitivity_tags

            agent = inventory.agents.get(event.agent_id)
            server = inventory.servers.get(event.server_id)
            yield (
                event,
                Call(
                    agent=agent_names(
                        agent.name if agent else event.agent_id,
                        agent.client_type.value if agent else "unknown",
                        event.agent_id,
                    ),
                    server=frozenset(
                        {event.server_id.lower(), *([server.name.lower()] if server else [])}
                    ),
                    tool=event.tool_name or "",
                    arguments=arguments,
                    server_status=server.status if server else ServerStatus.UNAPPROVED,
                    tool_state=inventory.tool_state(event),
                    examine=examine,
                ),
            )


def test_policies(
    store: Store,
    analyzer: Analyzer,
    policies: Iterable[Policy],
    *,
    session_id: str | None = None,
    since: datetime | None = None,
) -> TestResult:
    """What the policies would have done if all of them were switched on and enforced."""
    active = [
        policy.model_copy(update={"mode": PolicyMode.ENFORCE, "enabled": True})
        for policy in policies
    ]
    ids = store.events.search(
        limit=MAX_CALLS + 1,
        method="tools/call",
        direction=Direction.REQUEST,
        session_id=session_id,
        since=since,
    )
    inventory = _Inventory(store)
    counts = {policy.name: 0 for policy in active}
    result = TestResult(
        calls=0,
        blocked=0,
        alerted=0,
        not_checked=0,
        truncated=len(ids) > MAX_CALLS,
        policies=[],
        samples=[],
    )
    for event, call in _calls(store, analyzer, inventory, ids[:MAX_CALLS]):
        result.calls += 1
        if call is None:
            result.not_checked += 1
            continue
        ruling = decide(active, call)
        if ruling.policy is None:
            continue
        counts[ruling.policy] += 1
        result.alerted += ruling.decision is Decision.ALERT
        result.held += ruling.approval is not None
        if ruling.decision is Decision.BLOCK:
            result.blocked += 1
            if len(result.samples) < MAX_SAMPLES:
                agent = inventory.agents.get(event.agent_id)
                server = inventory.servers.get(event.server_id)
                result.samples.append(
                    Sample(
                        event_id=event.id,
                        ts=event.ts,
                        agent=agent.name if agent else event.agent_id,
                        server=server.name if server else event.server_id,
                        tool=event.tool_name or "",
                        arguments=json.dumps(call.arguments, ensure_ascii=False)[:300],
                        policy=ruling.policy,
                    )
                )
    result.policies = [PolicyResult(policy=name, decided=n) for name, n in counts.items()]
    return result


class ProfileSample(BaseModel):
    event_id: str
    ts: datetime
    server: str
    tool: str
    arguments: str
    effect: Effect
    rule_id: str | None
    """None if no rule allowed the call."""


class ProfileResult(BaseModel):
    digest: str
    """Send this back when switching the profile to enforce."""
    calls: int
    allowed: int
    denied: int
    """Calls that enforcing the profile would have blocked."""
    approval: int
    """Calls that would have waited for a person's approval."""
    not_checked: int
    truncated: bool
    samples: list[ProfileSample]
    """The newest calls that it would have stopped."""


def test_profile(
    store: Store,
    analyzer: Analyzer,
    agent_id: str,
    profile: Profile,
    scopes: dict[str, list[str]],
    *,
    since: datetime,
) -> ProfileResult:
    """What enforcing the profile would have done to the agent's recorded calls."""
    ids = store.events.search(
        limit=MAX_CALLS + 1,
        method="tools/call",
        direction=Direction.REQUEST,
        agent_id=agent_id,
        since=since,
    )
    inventory = _Inventory(store)
    result = ProfileResult(
        digest=profile.digest,
        calls=0,
        allowed=0,
        denied=0,
        approval=0,
        not_checked=0,
        truncated=len(ids) > MAX_CALLS,
        samples=[],
    )
    for event, call in _calls(store, analyzer, inventory, ids[:MAX_CALLS]):
        result.calls += 1
        if call is None:
            result.not_checked += 1
            continue
        verdict = profile.judge(call, scopes)
        if verdict.effect is Effect.ALLOW:
            result.allowed += 1
            continue
        if verdict.effect is Effect.DENY:
            result.denied += 1
        else:
            result.approval += 1
        if len(result.samples) < MAX_SAMPLES:
            server = inventory.servers.get(event.server_id)
            result.samples.append(
                ProfileSample(
                    event_id=event.id,
                    ts=event.ts,
                    server=server.name if server else event.server_id,
                    tool=event.tool_name or "",
                    arguments=json.dumps(call.arguments, ensure_ascii=False)[:300],
                    effect=verdict.effect,
                    rule_id=verdict.rule.id if verdict.rule else None,
                )
            )
    return result
