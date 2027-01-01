"""Tries out policies on calls that were recorded."""

import json
from collections import Counter, deque
from collections.abc import Iterable, Iterator
from datetime import datetime
from itertools import batched

from pydantic import BaseModel
from sqlmodel import Session as DbSession
from sqlmodel import select

from gatehold.control import Effect
from gatehold.engine.analyze import Analysis, Analyzer
from gatehold.engine.flow import Flow, Place, Sends
from gatehold.events import (
    Decision,
    Direction,
    Earlier,
    Event,
    PolicyMode,
    ServerStatus,
    answer_id,
)
from gatehold.policy.model import Call, Policy, ToolState, agent_names, decide
from gatehold.policy.profile import Profile
from gatehold.policy.window import Note, Window
from gatehold.proxy.redact import PARTIAL_TAG, Redactor
from gatehold.store.models import Agent, McpServer, Session, Tool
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
    earlier: list[Earlier] = []
    """What the agent had read before, if the policy looks at that."""


class UnclearTool(BaseModel):
    server: str
    tool: str
    calls: int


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
    held_samples: list[Sample] = []
    """The newest calls that would have waited for a person."""
    held_per_day: float = 0
    """How often somebody would have been asked, on days with calls."""
    unclear: list[UnclearTool] = []
    """Tools that were used after a sensitive read, and that only count as sending because nobody
    said that their server keeps what it is given. Only for policies that look back."""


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
        self.private = frozenset(store.options.private_repositories)

    def tool_state(self, event: Event) -> ToolState:
        tool = self.tools.get((event.server_id, event.tool_name or ""))
        if tool is None or tool.approved_hash is None:
            return ToolState.NEW
        return ToolState.APPROVED if tool.approved_hash == tool.desc_hash else ToolState.CHANGED


class _Reads:
    """What each window had read at every moment, worked out again from recorded events."""

    PAUSE_S = 12 * 3600
    """A window with no calls for so long was closed: numbers of processes are used again."""

    def __init__(self, store: Store, flow: Flow, inventory: _Inventory) -> None:
        self._flow = flow
        self._inventory = inventory
        self._windows: dict[tuple[str, str], tuple[Window, float]] = {}
        self._asked: dict[str, tuple[set[str], str]] = {}
        """What requests ask for, by the id of their answer."""
        with DbSession(store.database) as db:
            self._clients = {session.id: session.client for session in db.exec(select(Session))}

    def window(self, event: Event) -> Window:
        """Of the process that ran the agent. Without one, the session has a window of its own."""
        agent = self._inventory.agents.get(event.agent_id)
        client = self._clients.get(event.session_id)
        key = (agent.host if agent else "", client or event.session_id)
        found, last = self._windows.get(key, (None, 0.0))
        moment = event.ts.timestamp()
        if found is None or moment - last > self.PAUSE_S:
            found = Window()
        self._windows[key] = found, moment
        return found

    def ask(self, event: Event, arguments: object) -> None:
        tool = event.tool_name or ""
        tags = self._flow.reads(tool, arguments) | self._flow.outside(tool, arguments)
        of = self.window(event).fingerprint(event.server_id, tool, arguments)
        self._asked[answer_id(event.id)] = tags, of

    def note(self, event: Event) -> None:
        """The agent got this answer."""
        tags, of = self._asked.pop(event.id, (set(), event.id))
        text = event.result_redacted or ""
        try:
            result = json.loads(text)
        except ValueError:  # cut off when it was stored
            result = text
        failed = isinstance(result, dict) and ("code" in result or result.get("isError") is True)
        found, partly = self._flow.answered(result)
        # The secrets themselves are gone, but what they were was noted.
        found |= {tag for tag in event.sensitivity_tags if tag == "source:credential"}
        if text.count("«redacted:generic:") > 1:
            found.add("source:named_secret")
        if failed and not found and self._flow.only_failed({"error": result}):
            return
        server = self._inventory.servers.get(event.server_id)
        self.window(event).write(
            Note(
                ts=event.ts.timestamp(),
                server_id=event.server_id,
                server=server.name if server else event.server_id,
                tool=event.tool_name or "",
                tags=tuple(sorted(tags | found)),
                of=of,
                event=event.id,
                partial=partly or PARTIAL_TAG in event.sensitivity_tags,
            )
        )


def _events(
    store: Store,
    *,
    answers: bool,
    session_id: str | None = None,
    agent_id: str | None = None,
    since: datetime | None = None,
) -> tuple[Iterator[Event], bool]:
    """Calls, oldest first, and whether there were too many. With ``answers``, those as well."""

    def search(direction: Direction, limit: int) -> list[tuple[str, datetime, str]]:
        return store.events.search(
            limit=limit,
            method="tools/call",
            direction=direction,
            session_id=session_id,
            agent_id=agent_id,
            since=since,
        )

    ids = search(Direction.REQUEST, MAX_CALLS + 1)
    truncated = len(ids) > MAX_CALLS
    ids = ids[:MAX_CALLS]
    if answers:
        ids += search(Direction.RESPONSE, MAX_CALLS)
    # A request and its answer can have the same time. The answer's id is the longer one.
    ids.sort(key=lambda found: (found[1], found[0]))
    return (event for some in batched(ids, 500) for event in store.events.load(some)), truncated


def _calls(
    analyzer: Analyzer,
    inventory: _Inventory,
    events: Iterable[Event],
    reads: _Reads | None = None,
) -> Iterator[tuple[Event, Call | None]]:
    for event in events:
        if event.direction is Direction.RESPONSE:
            if reads:
                reads.note(event)
            continue
        try:
            arguments = _arguments(event)
        except ValueError:  # cut off when it was stored
            yield event, None
            continue

        def examine(event: Event = event, arguments: object = arguments) -> tuple[Analysis, bool]:
            found = analyzer.request(event.id, event.tool_name or "", arguments, Redactor())
            # The secrets themselves are gone, but what they were was noted.
            found.tags = [*event.sensitivity_tags, *found.tags]
            return found, PARTIAL_TAG in event.sensitivity_tags

        agent = inventory.agents.get(event.agent_id)
        server = inventory.servers.get(event.server_id)
        call = Call(
            agent=agent_names(
                agent.name if agent else event.agent_id,
                agent.client_type.value if agent else "unknown",
                event.agent_id,
            ),
            server=frozenset({event.server_id.lower(), *([server.name.lower()] if server else [])}),
            tool=event.tool_name or "",
            arguments=arguments,
            server_status=server.status if server else ServerStatus.UNAPPROVED,
            tool_state=inventory.tool_state(event),
            examine=examine,
        )
        if reads:
            _look_back(call, event, reads, analyzer.flow, server, inventory.private)
        yield event, call
        if reads:
            reads.ask(event, arguments)


def _look_back(
    call: Call,
    event: Event,
    reads: _Reads,
    flow: Flow,
    server: McpServer | None,
    private: frozenset[str],
) -> None:
    window = reads.window(event)
    approved = server is not None and server.status is ServerStatus.APPROVED
    place = Place(
        approved=approved,
        reach=server.reach if server and approved else None,
        code_host=server.code_host if server and approved else None,
        private=private,
    )
    moment = event.ts.timestamp()

    def itself() -> Note | None:
        tags = tuple(sorted(flow.reads(call.tool, call.arguments)))
        name = server.name if server else event.server_id
        return (
            Note(moment, event.server_id, name, call.tool, tags, event=event.id) if tags else None
        )

    call.moment = moment
    call.look_back = window.read
    call.itself = itself
    call.send = lambda: flow.sending(call.tool, call.arguments, place, call.analysis[0])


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
    inventory = _Inventory(store)
    chained = any(policy.chained for policy in active)
    reads = _Reads(store, analyzer.flow, inventory) if chained else None
    events, truncated = _events(store, answers=chained, session_id=session_id, since=since)
    counts = {policy.name: 0 for policy in active}
    result = TestResult(
        calls=0,
        blocked=0,
        alerted=0,
        not_checked=0,
        truncated=truncated,
        policies=[],
        samples=[],
    )
    samples: deque[Sample] = deque(maxlen=MAX_SAMPLES)
    held: deque[Sample] = deque(maxlen=MAX_SAMPLES)
    unclear: Counter[tuple[str, str]] = Counter()
    days = set()
    for event, call in _calls(analyzer, inventory, events, reads):
        result.calls += 1
        days.add(event.ts.date())
        if call is None:
            result.not_checked += 1
            continue
        server = inventory.servers.get(event.server_id)
        server_name = server.name if server else event.server_id
        if reads and _unclear(call):
            unclear[server_name, call.tool] += 1
        ruling = decide(active, call)
        if ruling.policy is None:
            continue
        counts[ruling.policy] += 1
        result.alerted += ruling.decision is Decision.ALERT
        result.held += ruling.approval is not None
        result.blocked += ruling.decision is Decision.BLOCK
        if ruling.decision is Decision.BLOCK or ruling.approval:
            agent = inventory.agents.get(event.agent_id)
            policy = next(one for one in active if one.name == ruling.policy)
            (held if ruling.approval else samples).append(
                Sample(
                    event_id=event.id,
                    ts=event.ts,
                    agent=agent.name if agent else event.agent_id,
                    server=server_name,
                    tool=event.tool_name or "",
                    arguments=json.dumps(call.arguments, ensure_ascii=False)[:300],
                    policy=ruling.policy,
                    earlier=[note.earlier for note in (policy.reads_that_count(call) or [])[:3]],
                )
            )
    result.policies = [PolicyResult(policy=name, decided=n) for name, n in counts.items()]
    result.samples, result.held_samples = list(reversed(samples)), list(reversed(held))
    result.held_per_day = round(result.held / max(1, len(days)), 1)
    result.unclear = [
        UnclearTool(server=name, tool=tool, calls=n) for (name, tool), n in unclear.most_common(20)
    ]
    return result


def _unclear(call: Call) -> bool:
    """Whether a call came after a sensitive read, and nobody has said if it sends anything."""
    read = any(tag.startswith("source:") for note in call.seen.notes for tag in note.tags)
    sending = call.sending
    return read and sending.itself is not Sends.LIKELY and sending.level is not Sends.NO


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
    events, truncated = _events(store, answers=False, agent_id=agent_id, since=since)
    inventory = _Inventory(store)
    result = ProfileResult(
        digest=profile.digest,
        calls=0,
        allowed=0,
        denied=0,
        approval=0,
        not_checked=0,
        truncated=truncated,
        samples=[],
    )
    samples: deque[ProfileSample] = deque(maxlen=MAX_SAMPLES)
    for event, call in _calls(analyzer, inventory, events):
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
        server = inventory.servers.get(event.server_id)
        samples.append(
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
    result.samples = list(reversed(samples))
    return result
