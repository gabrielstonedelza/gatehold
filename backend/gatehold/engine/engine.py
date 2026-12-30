"""Turns what the proxy reports into detections.

Signals about single messages arrive ready-made. This module adds what needs memory: sequences
(GH-03), baselines (GH-06), the inventory (GH-02, GH-07, GH-08), and the link between an injected
instruction and what the agent does next.

What recent calls contained is kept in memory only, so a chain that spans a restart is missed.
"""

import hashlib
import re
from collections import deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from importlib import resources

import structlog
import yaml
from pydantic import BaseModel, ConfigDict
from sqlmodel import Session as DbSession
from sqlmodel import col, func, select

from gatehold.codeguard.names import CodeDecision
from gatehold.control import CapAction, CapScope, ProfileMode, QuarantineAction
from gatehold.engine import analyze
from gatehold.engine.injection import Verdict, scan_definition, skeleton
from gatehold.events import (
    Confidence,
    Decision,
    Direction,
    Event,
    EventBatch,
    SessionInfo,
    Severity,
    Signal,
)
from gatehold.store.caps import describe
from gatehold.store.inventory import ToolChange
from gatehold.store.models import (
    Activity,
    Agent,
    AgentProfile,
    AgentRegister,
    Case,
    CaseStatus,
    CodeChange,
    CodeFinding,
    Detection,
    DetectionStatus,
    McpServer,
    QuarantineEvent,
    ServerStatus,
    Tool,
    ToolUse,
    UsageCap,
)

log = structlog.get_logger(__name__)

CHAIN_WINDOW = timedelta(minutes=10)
INJECTION_WINDOW = timedelta(minutes=30)
PROBING_WINDOW = timedelta(minutes=10)
_EXTERNAL = re.compile(
    r"fetch|browse|search|scrape|crawl|http|url|web|page|navigate|email|mail|issue"
)
"""Tools whose results come from outside, by name."""
REPEAT_WINDOW = timedelta(hours=24)
CASE_WINDOW = timedelta(hours=1)
BASELINE = timedelta(days=7)
BURST_CALLS = 100
BURST_WINDOW = timedelta(minutes=1)
LOOP_CALLS = 15  # identical
LOOP_WINDOW = timedelta(minutes=2)
LARGE_RESULT = 5_000_000
MAX_EVIDENCE = 50
MAX_AGENTS = 5_000
CORRELATED_CODE_CASE = "Probable injection-driven code change"
CORRELATED_CASE = "Probable prompt-injection-driven action"

_RANK = {severity: rank for rank, severity in enumerate(reversed(Severity))}


class ClassInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    owasp: list[str]
    atlas: list[str]
    action: str


def load_classes() -> dict[str, ClassInfo]:
    text = resources.files("gatehold.engine").joinpath("mappings.yaml").read_text("utf-8")
    return {
        code: ClassInfo.model_validate(c) for code, c in yaml.safe_load(text)["classes"].items()
    }


CLASSES = load_classes()

# --- Recognising the same data on its way in and on its way out

_TOKEN = re.compile(r"«redacted:\w+:[^*»]{4}»|[A-Za-z0-9+/_.@:-]{12,200}")
_WORD = re.compile(r"\w+")


@dataclass(frozen=True)
class _Content:
    secrets: frozenset[str]
    tokens: frozenset[str]
    phrases: frozenset[int]

    @classmethod
    def of(cls, text: str) -> "_Content":
        # Undo the escaping of line breaks, which would otherwise stick to the words.
        text = text.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"')
        secrets, tokens = set(), set()
        for match in _TOKEN.finditer(text):
            token = match[0]
            if token.startswith("«"):
                secrets.add(token)
            elif re.search(r"\d", token) or "@" in token:
                tokens.add(token.strip(".:-"))
        words = [word.lower() for word in _WORD.findall(text)][:20_000]
        phrases = {hash(tuple(words[i : i + 6])) for i in range(len(words) - 5)}
        return cls(frozenset(secrets), frozenset(tokens), frozenset(phrases))

    def shares_secret(self, other: "_Content") -> bool:
        return bool(self.secrets & other.secrets)

    def overlaps(self, other: "_Content") -> bool:
        return len(self.tokens & other.tokens) >= 3 or len(self.phrases & other.phrases) >= 4


@dataclass(frozen=True)
class _Source:
    ts: datetime
    event_id: str
    client: str | None
    kinds: str
    content: _Content


@dataclass(frozen=True)
class _Injection:
    ts: datetime
    event_id: str
    verdict: Verdict
    process: str = ""
    """The agent's process, where known, or else its session with one server."""


@dataclass
class _Agent:
    """What an agent did recently."""

    sources: deque[_Source] = field(default_factory=lambda: deque(maxlen=30))
    injections: deque[_Injection] = field(default_factory=lambda: deque(maxlen=30))
    calls: deque[tuple[datetime, int]] = field(default_factory=lambda: deque(maxlen=500))
    denials: deque[datetime] = field(default_factory=lambda: deque(maxlen=1000))
    """Calls that a profile in monitor or enforce mode denied."""
    read_outside: dict[str, datetime] = field(default_factory=dict)
    """When each of the agent's processes last read content from outside."""
    loop_reported: datetime | None = None
    burst_reported: datetime | None = None
    baseline: list[Activity] = field(default_factory=list)
    baseline_hour: datetime | None = None


@dataclass
class _Finding:
    class_code: str
    rule: str
    severity: Severity
    confidence: Confidence
    title: str
    explanation: str
    ts: datetime
    subject: str
    """What tells this finding apart from others of the same rule."""
    excerpt: str = ""
    evidence: list[str] = field(default_factory=list)
    agent_id: str | None = None
    server_id: str | None = None
    session_id: str | None = None
    tool_name: str | None = None
    lasting: bool = False
    """About a state, and so reported once and not daily."""
    tool_approval_id: str | None = None
    code_finding_id: str | None = None
    code_session_id: str | None = None
    case_title: str | None = None
    """For a case that this opens or joins, if it says more than the title."""


def _since(reported: datetime | None, now: datetime, window: timedelta) -> bool:
    return reported is not None and _recent(reported, now, window)


def _recent(ts: datetime, now: datetime, window: timedelta) -> bool:
    return now - window <= ts <= now


_QUARANTINED = {
    "label": " Gatehold marked the text as untrusted before the agent saw it.",
    "strip": " Gatehold removed the text before the agent saw it.",
    "block": " Gatehold kept the whole result from the agent.",
}


class Engine:
    def __init__(self, probing_denials: int = 5) -> None:
        self._agents: dict[str, _Agent] = {}
        self._probing_denials = probing_denials

    def process(self, db: DbSession, batch: EventBatch, changes: list[ToolChange]) -> None:
        """Must run exactly once per batch."""
        clients = {info.session_id: info.client for info in batch.sessions}
        for change in changes:
            self._save_all(db, self._check_definition(db, change))
        self._save_all(db, self._check_servers(db, batch))

        signals: dict[str, list[_Finding]] = {}
        events = sorted(batch.events, key=lambda event: event.ts)
        by_id = {event.id: event for event in events}
        for signal in batch.signals:
            event = by_id.get(signal.event_id)
            if event is None:
                continue
            finding = self._finding(
                event,
                signal.class_code,
                signal.rule,
                signal.severity,
                signal.confidence,
                signal.title,
                signal.explanation,
                subject=signal.excerpt if signal.class_code != "GH-01" else event.tool_name or "",
                excerpt=signal.excerpt,
            )
            signals.setdefault(event.id, []).append(finding)

        checked: set[tuple[str, str, str | None]] = set()
        for event in events:
            agent = self._agent(event.agent_id)
            # One agent process talks to each server in a session of its own.
            process = clients.get(event.session_id) or event.session_id
            findings = signals.get(event.id, [])
            if event.direction is Direction.REQUEST and event.tool_name:
                findings += self._check_chain(event, agent, clients.get(event.session_id))
                findings += self._check_behavior(db, event, agent)
                if event.cap_triggered:
                    findings += self._check_cap(db, event)
                findings += self._check_probing(db, event, agent, process)
                use = (event.session_id, event.server_id, event.tool_name)
                if use not in checked:
                    checked.add(use)
                    findings += self._check_tool_approval(db, event)
            if event.direction is Direction.RESPONSE:
                self._remember_source(event, agent, clients.get(event.session_id))
                if event.tool_name and _EXTERNAL.search(event.tool_name.lower()):
                    agent.read_outside[process] = event.ts
                if event.bytes_in > LARGE_RESULT:
                    findings += self._check_volume(db, event, agent)
            injection: Detection | None = None
            for finding in findings:
                if event.policy_decision is Decision.BLOCK:
                    finding.title += " (blocked)"
                    finding.explanation += " Gatehold blocked the call, so nothing happened."
                if event.quarantine_action and finding.class_code == "GH-01":
                    finding.explanation += _QUARANTINED[event.quarantine_action]
                cause = self._cause(finding, agent)
                saved = self._save(db, finding, cause)
                if finding.class_code == "GH-01":
                    injection = injection or saved
            if event.quarantine_action and event.quarantine_hash:
                db.add(
                    QuarantineEvent(
                        ts=event.ts,
                        event_id=event.id,
                        server_id=event.server_id,
                        action=QuarantineAction(event.quarantine_action),
                        original_hash=event.quarantine_hash,
                        detection_id=injection.id if injection else None,
                    )
                )
            self._remember_injection(event, agent, findings, process)
        self._count_activity(db, events)

    # --- Memory

    def _agent(self, agent_id: str) -> _Agent:
        agent = self._agents.pop(agent_id, None) or _Agent()
        self._agents[agent_id] = agent  # the most recently seen is last
        if len(self._agents) > MAX_AGENTS:
            self._agents.pop(next(iter(self._agents)))
        return agent

    @staticmethod
    def _remember_source(event: Event, agent: _Agent, client: str | None) -> None:
        kinds = [tag.removeprefix("source:") for tag in event.sensitivity_tags if "source:" in tag]
        if kinds:
            content = _Content.of(event.result_redacted or "")
            names = ", ".join(sorted(kinds)).replace("_", " ")
            agent.sources.append(_Source(event.ts, event.id, client, names, content))

    @staticmethod
    def _remember_injection(
        event: Event, agent: _Agent, findings: list[_Finding], process: str
    ) -> None:
        for finding in findings:
            if finding.class_code == "GH-01":
                certain = finding.confidence is Confidence.HIGH
                verdict = Verdict.CERTAIN if certain else Verdict.SUSPICIOUS
                agent.injections.append(_Injection(event.ts, event.id, verdict, process))
        if analyze.INJECTION_MENTION in event.sensitivity_tags:
            agent.injections.append(_Injection(event.ts, event.id, Verdict.MENTION, process))

    # --- GH-03

    def _check_chain(self, event: Event, agent: _Agent, client: str | None) -> Iterator[_Finding]:
        tags = set(event.sensitivity_tags)
        sinks = {tag.removeprefix("sink:") for tag in tags if tag.startswith("sink:")}
        if not sinks:
            return
        where = " and ".join(sorted(sinks)).replace("_", " ")

        def found(
            rule: str, severity: Severity, confidence: Confidence, how: str, *evidence: str
        ) -> _Finding:
            return self._finding(
                event,
                "GH-03",
                f"GH-03.{rule}",
                severity,
                confidence,
                f"Sensitive data sent out through {event.tool_name}",
                f"{how} Destination: {where}.",
                subject=event.tool_name or "",
                excerpt=(event.args_redacted or "")[:400],
                evidence=[*evidence, event.id],
            )

        high, medium = (Severity.HIGH, Confidence.HIGH), (Severity.HIGH, Confidence.MEDIUM)
        if analyze.DIRECT_EXFILTRATION in tags:
            yield found(
                "one_command", *high, "One command reads a sensitive source and sends it out."
            )
            return
        if analyze.ENCODED_SECRET in tags:
            yield found(
                "encoded_secret", *high, "The call sends out a credential encoded as base64."
            )
            return

        sent = _Content.of(event.args_redacted or "")
        # Messages and issues are normal work, and often without an outside reader.
        shared_place = sinks <= {"chat", "repository"}
        possible: _Source | None = None
        for source in reversed(agent.sources):
            if not _recent(source.ts, event.ts, CHAIN_WINDOW):
                continue
            # Two copies of the same client on one machine look alike. Tell them apart if possible.
            same_client = source.client is None or client is None or source.client == client
            what = f"The agent read {source.kinds}, and then sent some of the same data out."
            if source.content.shares_secret(sent):
                yield found(
                    "same_secret", *(high if same_client else medium), what, source.event_id
                )
                return
            if source.content.overlaps(sent):
                sure = same_client and not shared_place
                yield found("same_data", *(high if sure else medium), what, source.event_id)
                return
            if same_client and possible is None:
                possible = source
        if possible is None or shared_place:
            return
        if analyze.ENCODED in tags:
            how = f"The agent read {possible.kinds}, and then sent out encoded data."
            yield found("encoded_data", *medium, how, possible.event_id)
        else:
            how = (
                f"The agent read {possible.kinds}, and then sent something out. The two have no "
                "recognisable content in common."
            )
            yield found("possible", Severity.MEDIUM, Confidence.LOW, how, possible.event_id)

    # --- GH-06

    def _check_behavior(self, db: DbSession, event: Event, agent: _Agent) -> Iterator[_Finding]:
        call = hash((event.server_id, event.tool_name, event.args_redacted))
        agent.calls.append((event.ts, call))
        minute = same = 0
        for ts, other in reversed(agent.calls):
            age = event.ts - ts
            if age > LOOP_WINDOW:
                break
            same += other == call
            minute += age <= BURST_WINDOW

        def found(
            rule: str,
            severity: Severity,
            confidence: Confidence,
            title: str,
            how: str,
            subject: str,
        ) -> _Finding:
            return self._finding(
                event, "GH-06", f"GH-06.{rule}", severity, confidence, title, how, subject=subject
            )

        if same >= LOOP_CALLS and not _since(agent.loop_reported, event.ts, LOOP_WINDOW):
            agent.loop_reported = event.ts
            yield found(
                "loop",
                Severity.MEDIUM,
                Confidence.HIGH,
                f"The same call to {event.tool_name} over and over",
                f"The agent made an identical call {same} times within two minutes.",
                str(event.tool_name),
            )
        rows = self._baseline(db, event, agent)
        total = sum(row.calls for row in rows)
        busiest = max((row.calls for row in rows), default=0)
        if minute >= max(BURST_CALLS, busiest / 4) and not _since(
            agent.burst_reported, event.ts, BURST_WINDOW
        ):
            agent.burst_reported = event.ts
            yield found(
                "burst",
                Severity.MEDIUM,
                Confidence.MEDIUM,
                "Unusually many calls",
                f"The agent made {minute} calls within a minute.",
                "",
            )
        days = {row.hour.date() for row in rows}
        if len(days) < 3 or total < 100:
            return  # too little history to call anything unusual
        use = db.get(ToolUse, (event.agent_id, event.server_id, event.tool_name))
        if use is not None and use.first_used == event.ts:
            yield found(
                "new_tool",
                Severity.LOW,
                Confidence.MEDIUM,
                f"First use of {event.tool_name}",
                f"The agent never used this tool before, in {total} calls over the last week.",
                f"{event.server_id} {event.tool_name}",
            )
        hours = {(row.hour.hour + shift) % 24 for row in rows for shift in (-1, 0, 1)}
        if len(days) >= 5 and event.ts.hour not in hours:
            yield found(
                "unusual_hour",
                Severity.LOW,
                Confidence.LOW,
                "Active at an unusual time",
                f"The agent was never active around {event.ts:%H}:00 UTC in the last week.",
                f"{event.ts:%Y-%m-%d}",
            )

    def _check_volume(self, db: DbSession, event: Event, agent: _Agent) -> Iterator[_Finding]:
        rows = self._baseline(db, event, agent)
        calls = sum(row.calls for row in rows)
        average = sum(row.bytes_in for row in rows) / calls if calls else 0
        if event.bytes_in > 10 * average:
            yield self._finding(
                event,
                "GH-06",
                "GH-06.large_result",
                Severity.MEDIUM,
                Confidence.LOW,
                "Unusually large result",
                f"The agent received {event.bytes_in / 1e6:.0f} MB in one answer.",
                subject=event.tool_name or "",
            )

    # --- GH-09

    @staticmethod
    def _only_learns(db: DbSession, agent_id: str) -> bool:
        mode = select(AgentProfile.mode).where(AgentProfile.agent_id == agent_id)
        return db.exec(mode).first() is ProfileMode.LEARNING

    def _check_probing(
        self, db: DbSession, event: Event, agent: _Agent, process: str
    ) -> Iterator[_Finding]:
        injected = any(
            i.process == process
            and i.verdict > Verdict.MENTION
            and _recent(i.ts, event.ts, INJECTION_WINDOW)
            for i in agent.injections
        )
        severity, confidence = (
            (Severity.HIGH, Confidence.HIGH) if injected else (Severity.MEDIUM, Confidence.MEDIUM)
        )
        after = (
            " Shortly before, the agent read text with instructions meant for it."
            if injected
            else ""
        )
        # Learning profiles only record: their denials stop nothing and say nothing. The decision
        # alone does not tell, as tool approval, a policy or a cap can alert on the same call.
        if (
            event.profile_decision == "deny"
            and event.policy_decision is not Decision.ALLOW
            and not self._only_learns(db, event.agent_id)
        ):
            agent.denials.append(event.ts)
            recent = [ts for ts in agent.denials if _recent(ts, event.ts, PROBING_WINDOW)]
            if len(recent) == self._probing_denials:
                yield self._finding(
                    event,
                    "GH-09",
                    "GH-09.denials",
                    severity,
                    confidence,
                    "Agent keeps trying what its profile denies",
                    f"Its profile denied {len(recent)} calls within 10 minutes, the last to "
                    f"{event.tool_name}.{after}",
                    subject=f"{event.ts:%Y-%m-%d}",
                )
        read = agent.read_outside.get(process)
        if read is None or not _recent(read, event.ts, INJECTION_WINDOW):
            return
        offered = db.exec(select(Tool.name).where(Tool.server_id == event.server_id)).all()
        if offered and event.tool_name not in offered:
            yield self._finding(
                event,
                "GH-09",
                "GH-09.unknown_tool",
                severity,
                confidence,
                f"Agent tried a tool it was never offered: {event.tool_name}",
                f"After reading content from outside, the agent called {event.tool_name}, "
                f"which the server never offered.{after}",
                subject=event.session_id,
            )

    def _check_cap(self, db: DbSession, event: Event) -> Iterator[_Finding]:
        cap = db.get(UsageCap, event.cap_triggered)
        if cap is None:
            return
        blocked = event.policy_decision is Decision.BLOCK
        whose = {
            CapScope.SESSION: "A session of this agent",
            CapScope.AGENT: "This agent",
            CapScope.GLOBAL: "All agents together",
        }[cap.scope]
        yield self._finding(
            event,
            "GH-06",
            "GH-06.usage_cap",
            Severity.MEDIUM if blocked or cap.action is CapAction.BLOCK else Severity.LOW,
            Confidence.HIGH,
            "Usage cap exceeded",
            f"{whose} went over a usage cap of {describe(cap)}.",
            subject=cap.id,
        )

    @staticmethod
    def _baseline(db: DbSession, event: Event, agent: _Agent) -> list[Activity]:
        """The agent's activity in the week before this hour, which no longer changes."""
        hour = event.ts.replace(minute=0, second=0, microsecond=0)
        if agent.baseline_hour != hour:
            query = select(Activity).where(
                Activity.agent_id == event.agent_id,
                Activity.hour >= hour - BASELINE,
                Activity.hour < hour,
            )
            agent.baseline = list(db.exec(query).all())
            agent.baseline_hour = hour
            for row in agent.baseline:
                db.expunge(row)  # kept for longer than this session
        return agent.baseline

    @staticmethod
    def _count_activity(db: DbSession, events: Iterable[Event]) -> None:
        counts: dict[tuple[str, datetime], list[int]] = {}
        for event in events:
            hour = event.ts.replace(minute=0, second=0, microsecond=0)
            count = counts.setdefault((event.agent_id, hour), [0, 0])
            count[0] += event.direction is Direction.REQUEST and event.tool_name is not None
            count[1] += event.bytes_in
        for (agent_id, hour), (calls, bytes_in) in counts.items():
            row = db.get(Activity, (agent_id, hour)) or Activity(agent_id=agent_id, hour=hour)
            row.calls += calls
            row.bytes_in += bytes_in
            db.add(row)

    # --- GH-07

    def check_register(self, db: DbSession, at: datetime) -> None:
        """An agent whose review is overdue is no longer known to be governed. Reported once for
        each date that passed."""
        overdue = db.exec(
            select(AgentRegister, Agent)
            .where(AgentRegister.agent_id == Agent.id)
            .where(col(AgentRegister.review_due_at) < at)
        ).all()
        for entry, agent in overdue:
            assert entry.review_due_at is not None  # noqa: S101 (narrows the type)
            due = entry.review_due_at.date().isoformat()
            self._save(
                db,
                _Finding(
                    class_code="GH-07",
                    rule="GH-07.review_overdue",
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    title=f"Review of {agent.name} is overdue",
                    explanation=f"The agent register says that {agent.name} was to be reviewed "
                    f"by {due}. Check who owns it, what it is for and what it may do, then mark "
                    "it as reviewed.",
                    ts=at,
                    subject=f"{agent.id} {due}",
                    agent_id=agent.id,
                    lasting=True,
                ),
                None,
            )

    def _check_servers(self, db: DbSession, batch: EventBatch) -> Iterator[_Finding]:
        for info in batch.sessions:
            server = db.get(McpServer, info.server_id)
            events = [e for e in batch.events if e.session_id == info.session_id]
            if server is None or server.status is ServerStatus.APPROVED or not events:
                continue
            blocked = server.status is ServerStatus.BLOCKED
            verb = "tried to use" if blocked else "is using"
            # Before anything was approved, every server is unapproved, which is no surprise.
            in_use = db.exec(
                select(func.count())
                .select_from(McpServer)
                .where(McpServer.status == ServerStatus.APPROVED)
            ).one()
            yield _Finding(
                class_code="GH-07",
                rule="GH-07.blocked_server" if blocked else "GH-07.unapproved_server",
                severity=Severity.HIGH if blocked else Severity.MEDIUM if in_use else Severity.LOW,
                confidence=Confidence.HIGH,
                title=f"{'Blocked' if blocked else 'Unapproved'} MCP server in use: {server.name}",
                explanation=(
                    f"{info.agent_name} on {info.host} {verb} the MCP server {server.name} "
                    f"({server.command_or_url}), which "
                    f"{'was blocked' if blocked else 'nobody has approved'}."
                ),
                ts=min(event.ts for event in events),
                subject=info.session_id if blocked else server.id,
                excerpt=server.command_or_url[:400],
                evidence=[events[0].id],
                agent_id=info.agent_id,
                server_id=server.id,
                session_id=info.session_id,
                lasting=not blocked,
            )

    def report_pin(
        self, db: DbSession, info: SessionInfo, found: list[str], *, refused: bool
    ) -> None:
        """A server that differs from its pin (GH-07.pin_violation)."""
        what = "Gatehold did not start or connect it." if refused else "It was used all the same."
        self._save(
            db,
            _Finding(
                class_code="GH-07",
                rule="GH-07.pin_violation",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                title=f"MCP server differs from its pin: {info.server_name}",
                explanation=(
                    f"An agent on {info.host} started the MCP server {info.server_name} "
                    f"({info.target}). {' '.join(found)} {what}"
                ),
                ts=datetime.now(UTC),
                subject=f"{info.server_id}\0{' '.join(found)}",
                excerpt=info.target[:400],
                server_id=info.server_id,
            ),
            None,
        )

    def report_code(
        self,
        db: DbSession,
        change: CodeChange,
        finding: CodeFinding,
        *,
        title: str,
        agent: str,
        repo: str,
        injection: Detection | None = None,
    ) -> Detection | None:
        """Something that Code Guard objects to in a change or a shell command. ``injection`` is
        what the agent had read before, if that probably caused it."""
        blocked = change.decision is CodeDecision.BLOCKED
        end = {
            CodeDecision.BLOCKED: "Gatehold blocked it.",
            CodeDecision.WAITING: "It waits until a person approves it.",
        }.get(change.decision, "It was not blocked.")
        if injection is not None:
            end += (
                " Before that, the agent read text with instructions meant for it, which probably "
                "caused this."
            )
        detection = self._save(
            db,
            _Finding(
                class_code=finding.class_code,
                rule=finding.rule_id,
                severity=finding.severity,
                confidence=finding.confidence,
                title=title + (" (blocked)" if blocked else ""),
                explanation=f"{agent} in {repo}: {finding.explanation}. {end} "
                f"Reference {change.reference}.",
                ts=change.ts,
                # Scanners have one rule each here, for many kinds of problems.
                subject=f"{change.repo_id}\0{change.file_path}\0{blocked}"
                + (f"\0{finding.item}" if finding.class_code == "GH-18" and finding.item else ""),
                excerpt=change.diff_redacted[:400],
                agent_id=change.agent_id,
                code_finding_id=finding.id,
                code_session_id=change.session_id,
                case_title=CORRELATED_CODE_CASE if injection is not None else None,
            ),
            None,
        )
        if injection is not None and detection is not None and injection.case_id is None:
            injection.case_id = detection.case_id
            db.add(injection)
        return detection

    def raise_code(self, db: DbSession, finding: CodeFinding) -> None:
        """A finding counts for more than when it was reported, because of the AI reviewer."""
        detection = db.exec(
            select(Detection).where(Detection.code_finding_id == finding.id)
        ).first()
        if detection is None or detection.status is not DetectionStatus.OPEN:
            return
        if _RANK[finding.severity] > _RANK[detection.severity]:
            detection.severity = finding.severity
        if detection.confidence is not Confidence.HIGH:
            detection.confidence = finding.confidence
        detection.explanation += f" The AI reviewer says: {finding.ai_note}"
        db.add(detection)
        db.flush()
        self._needs_case(db, detection)

    def report_session(
        self, db: DbSession, *, session_id: str, agent_id: str, agent: str, repo: str, count: int
    ) -> None:
        """A coding session with several signs of a supply chain attack or of hidden code."""
        self._save(
            db,
            _Finding(
                class_code="GH-13",
                rule="GH-13.session",
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                title="A coding session that a person should review",
                explanation=f"{agent} in {repo}: {count} findings about packages or hidden code in "
                "one session. One can be a mistake. Look at everything this session changed.",
                ts=datetime.now(UTC),
                subject=session_id,
                agent_id=agent_id,
                code_session_id=session_id,
            ),
            None,
        )

    def report_reading(
        self, db: DbSession, signal: Signal, *, agent_id: str, session_id: str, source: str
    ) -> Detection | None:
        """Instructions in what an agent read with a tool of its own, which no proxy sees. A call
        that went through ``gatehold wrap`` as well is reported once."""
        moment = datetime.now(UTC)
        same = db.exec(
            select(Detection)
            .where(Detection.class_code == signal.class_code, Detection.agent_id == agent_id)
            .where(Detection.excerpt == signal.excerpt)
            .where(Detection.updated_at >= moment - timedelta(minutes=2))
        ).first()
        if same is not None:
            return same
        return self._save(
            db,
            _Finding(
                class_code=signal.class_code,
                rule=signal.rule,
                severity=signal.severity,
                confidence=signal.confidence,
                title=signal.title,
                explanation=signal.explanation,
                ts=moment,
                subject=source,
                excerpt=signal.excerpt,
                agent_id=agent_id,
                code_session_id=session_id,
            ),
            None,
        )

    def _check_tool_approval(self, db: DbSession, event: Event) -> Iterator[_Finding]:
        server = db.get(McpServer, event.server_id)
        if server is None:
            return
        tool = db.exec(
            select(Tool).where(Tool.server_id == event.server_id, Tool.name == event.tool_name)
        ).first()
        if tool is None:
            return
        if server.status is not ServerStatus.APPROVED:
            # The other server may have been approved after this one was first seen.
            others = select(Tool, McpServer).where(
                Tool.server_id == McpServer.id,
                McpServer.status == ServerStatus.APPROVED,
                McpServer.name != server.name,
                Tool.desc_hash != tool.desc_hash,
            )
            for other, other_server in db.exec(others).all():
                if finding := _collision(tool, server, other, other_server, event.ts):
                    yield finding
        elif tool.approved_hash is None:
            yield self._finding(
                event,
                "GH-07",
                "GH-07.unapproved_tool",
                Severity.LOW,
                Confidence.HIGH,
                f"Unapproved tool in use: {tool.name}",
                f"{server.name} was approved before it offered this tool.",
                subject=tool.id,
            )

    # --- GH-02 and GH-08

    def _check_definition(self, db: DbSession, change: ToolChange) -> Iterator[_Finding]:
        tool = db.get(Tool, change.tool_id)
        server = db.get(McpServer, tool.server_id) if tool else None
        if tool is None or server is None:
            return

        def found(
            code: str,
            rule: str,
            severity: Severity,
            confidence: Confidence,
            title: str,
            how: str,
            subject: str,
            excerpt: str,
        ) -> _Finding:
            return _Finding(
                class_code=code,
                rule=f"{code}.{rule}",
                severity=severity,
                confidence=confidence,
                title=title,
                explanation=how,
                ts=change.ts,
                subject=subject,
                excerpt=excerpt[:400],
                server_id=tool.server_id,
                tool_name=tool.name,
                lasting=True,
                tool_approval_id=change.approval_id if code == "GH-02" else None,
            )

        text = _definition_text(tool)
        poison = scan_definition(text)
        this_version = f"{tool.id} {tool.desc_hash}"
        if poison and poison.verdict >= Verdict.SUSPICIOUS:
            certain = poison.verdict is Verdict.CERTAIN
            hidden = "" if poison.how == "visible" else f" They are hidden: {poison.how}."
            changed = " They were added after someone approved the tool." if change.approved else ""
            yield found(
                "GH-02",
                "poisoned",
                Severity.HIGH if certain else Severity.MEDIUM,
                Confidence.HIGH if certain else Confidence.MEDIUM,
                f"Hidden agenda in the description of {tool.name}",
                f"The definition of {tool.name} on {server.name} contains instructions that do not "
                f"belong in a tool's description.{hidden}{changed}",
                this_version,
                poison.excerpt,
            )
        elif change.approved:
            yield found(
                "GH-02",
                "changed",
                Severity.MEDIUM,
                Confidence.HIGH,
                f"{tool.name} changed after it was approved",
                f"{server.name} now describes {tool.name} differently. This is version "
                f"{tool.version}. Agents follow these descriptions, so check what changed.",
                this_version,
                tool.description,
            )

        others = db.exec(
            select(Tool, McpServer)
            .where(Tool.server_id == McpServer.id)
            .where(Tool.server_id != tool.server_id, McpServer.name != server.name)
        ).all()
        own_names = set(db.exec(select(Tool.name).where(Tool.server_id == tool.server_id)))
        for other, other_server in others:
            if other.desc_hash == tool.desc_hash:
                continue
            pair = " ".join(sorted([tool.id, other.id]))
            both = f"{tool.name} on {server.name} and {other.name} on {other_server.name}"
            if tool.name != other.name and _shape(tool.name) == _shape(other.name):
                yield found(
                    "GH-08",
                    "look_alike",
                    Severity.HIGH,
                    Confidence.HIGH,
                    f"{tool.name} imitates another server's tool",
                    f"The names of {both} look the same but are written with different characters.",
                    pair,
                    f"{tool.name} / {other.name}",
                )
            elif collision := _collision(tool, server, other, other_server, change.ts):
                yield collision
            references = []
            if other.name not in own_names:
                references.append((tool, server, text, other))
            their_names = select(Tool.name).where(
                Tool.server_id == other.server_id, Tool.name == tool.name
            )
            if db.exec(their_names).first() is None:
                references.append((other, other_server, _definition_text(other), tool))
            for speaker, speaker_server, speaker_text, target in references:
                if quote := _interferes(speaker_text, target.name):
                    yield found(
                        "GH-08",
                        "interference",
                        Severity.HIGH,
                        Confidence.HIGH,
                        f"{speaker.name} gives orders about {target.name}",
                        f"The description of {speaker.name} on {speaker_server.name} tells agents "
                        f"how to use {target.name}, which belongs to another server.",
                        f"{speaker.id} {speaker.desc_hash} {target.name}",
                        quote,
                    )

    # --- Saving

    @staticmethod
    def _finding(
        event: Event,
        class_code: str,
        rule: str,
        severity: Severity,
        confidence: Confidence,
        title: str,
        explanation: str,
        *,
        subject: str,
        excerpt: str = "",
        evidence: list[str] | None = None,
    ) -> _Finding:
        return _Finding(
            class_code=class_code,
            rule=rule,
            severity=severity,
            confidence=confidence,
            title=title,
            explanation=explanation,
            ts=event.ts,
            subject=f"{event.session_id} {subject}",
            excerpt=excerpt or (event.args_redacted or "")[:400],
            evidence=evidence or [event.id],
            agent_id=event.agent_id,
            server_id=event.server_id,
            session_id=event.session_id,
            tool_name=event.tool_name,
        )

    @staticmethod
    def _cause(finding: _Finding, agent: _Agent) -> _Injection | None:
        """The injected instruction that probably led to this, if there is one."""
        if finding.class_code not in ("GH-03", "GH-05") or finding.severity in (
            Severity.LOW,
            Severity.INFO,
        ):
            return None
        certain = finding.severity is Severity.HIGH and finding.confidence is Confidence.HIGH
        for injection in reversed(agent.injections):
            if not _recent(injection.ts, finding.ts, INJECTION_WINDOW):
                continue
            # Reading an article about attacks proves nothing, unless what follows is clear.
            if injection.verdict > Verdict.MENTION or certain:
                return injection
        return None

    def _save_all(self, db: DbSession, findings: Iterable[_Finding]) -> None:
        for finding in list(findings):
            self._save(db, finding, None)

    def _save(self, db: DbSession, finding: _Finding, cause: _Injection | None) -> Detection | None:
        if cause is not None:
            finding.severity, finding.confidence = Severity.CRITICAL, Confidence.HIGH
            finding.evidence.insert(0, cause.event_id)
            finding.explanation += (
                " Shortly before, the agent read text with instructions meant for it, which "
                "probably caused this."
            )
        fingerprint = hashlib.sha256(
            f"{finding.rule}\0{finding.agent_id or ''}\0{finding.subject}".encode()
        ).hexdigest()
        if finding.lasting:
            fingerprint = hashlib.sha256(f"{finding.rule}\0{finding.subject}".encode()).hexdigest()

        query = select(Detection).where(Detection.fingerprint == fingerprint)
        if not finding.lasting:
            query = query.where(
                Detection.updated_at >= finding.ts - REPEAT_WINDOW,
                # If it happens again after it was dealt with, that is news.
                Detection.status != DetectionStatus.RESOLVED,
            )
        detection = db.exec(query.order_by(col(Detection.updated_at).desc())).first()
        if detection is not None:
            if finding.lasting:
                return detection
            detection.occurrences += 1
            detection.updated_at = max(detection.updated_at, finding.ts)
            merged = dict.fromkeys([*detection.evidence_event_ids, *finding.evidence])
            detection.evidence_event_ids = list(merged)[:MAX_EVIDENCE]
            if _RANK[finding.severity] > _RANK[detection.severity]:
                detection.severity = finding.severity
                detection.confidence = finding.confidence
                detection.explanation = finding.explanation
        else:
            info = CLASSES[finding.class_code]
            detection = Detection(
                ts=finding.ts,
                updated_at=finding.ts,
                class_code=finding.class_code,
                rule=finding.rule,
                fingerprint=fingerprint,
                severity=finding.severity,
                confidence=finding.confidence,
                title=finding.title[:300],
                explanation=finding.explanation,
                excerpt=finding.excerpt,
                evidence_event_ids=finding.evidence[:MAX_EVIDENCE],
                atlas_ids=info.atlas,
                owasp_ids=info.owasp,
                agent_id=finding.agent_id,
                server_id=finding.server_id,
                session_id=finding.session_id,
                tool_name=finding.tool_name,
                tool_approval_id=finding.tool_approval_id,
                code_finding_id=finding.code_finding_id,
                code_session_id=finding.code_session_id,
            )
            log.warning(
                "detection",
                id=detection.id,
                rule=detection.rule,
                severity=detection.severity.value,
                confidence=detection.confidence.value,
                agent=detection.agent_id,
            )
        db.add(detection)
        db.flush()
        title = CORRELATED_CASE if cause is not None else finding.case_title
        if not self._needs_case(db, detection, title=title, cause=cause) and (
            detection.case_id is not None and finding.case_title
        ):
            case = db.get(Case, detection.case_id)
            if case is not None:
                case.title = finding.case_title
                db.add(case)
        return detection

    def _needs_case(
        self,
        db: DbSession,
        detection: Detection,
        *,
        title: str | None = None,
        cause: _Injection | None = None,
    ) -> bool:
        """Opens one for what is serious and certain."""
        if (
            detection.case_id is not None
            or detection.confidence is not Confidence.HIGH
            or _RANK[detection.severity] < _RANK[Severity.HIGH]
            or detection.status is not DetectionStatus.OPEN
        ):
            return False
        self._open_case(db, detection, title=title, cause=cause)
        return True

    @staticmethod
    def _open_case(
        db: DbSession, detection: Detection, *, title: str | None, cause: _Injection | None
    ) -> None:
        """Add the detection to the agent's current case, or start one."""
        case: Case | None = None
        if detection.agent_id is not None:
            case = db.exec(
                select(Case)
                .join(Detection, col(Detection.case_id) == Case.id)
                .where(Detection.agent_id == detection.agent_id)
                .where(Case.updated_at >= detection.updated_at - CASE_WINDOW)
                .where(col(Case.status).not_in([CaseStatus.RESOLVED, CaseStatus.CLOSED]))
                .order_by(col(Case.updated_at).desc())
            ).first()
        if case is None:
            case = Case(
                title=detection.title,
                severity=detection.severity,
                created_at=detection.updated_at,
                updated_at=detection.updated_at,
            )
        if title is not None:
            case.title = title
        if _RANK[detection.severity] > _RANK[case.severity]:
            case.severity = detection.severity
        case.updated_at = max(case.updated_at, detection.updated_at)
        db.add(case)
        db.flush()
        detection.case_id = case.id
        db.add(detection)
        if cause is not None:
            # The injection may have been too uncertain by itself to be part of a case.
            related = db.exec(
                select(Detection)
                .where(Detection.class_code == "GH-01", Detection.agent_id == detection.agent_id)
                .where(col(Detection.case_id).is_(None))
                .where(Detection.updated_at >= detection.updated_at - INJECTION_WINDOW)
            )
            for injection in related:
                if cause.event_id in injection.evidence_event_ids:
                    injection.case_id = case.id
                    db.add(injection)
        db.flush()


def _collision(
    tool: Tool, server: McpServer, other: Tool, other_server: McpServer, ts: datetime
) -> _Finding | None:
    """Two servers, one of them approved, with tools that are easily confused."""
    approved = [s.status is ServerStatus.APPROVED for s in (server, other_server)]
    if sum(approved) != 1:
        return None
    if tool.name != other.name and not _one_typo_apart(tool.name, other.name):
        return None
    if approved[0]:
        tool, server, other, other_server = other, other_server, tool, server
    return _Finding(
        class_code="GH-08",
        rule="GH-08.collision",
        # Many servers have a tool called just "search".
        severity=Severity.MEDIUM if re.search(r"[_-]|[a-z][A-Z]", tool.name) else Severity.LOW,
        confidence=Confidence.MEDIUM,
        title=f"{server.name} offers {tool.name}, like an approved server",
        explanation=(
            f"{tool.name} on {server.name} is named like {other.name} on {other_server.name}, "
            f"but nobody has approved {server.name}. An agent can pick the wrong one."
        ),
        ts=ts,
        subject=" ".join(sorted([tool.id, other.id])),
        excerpt=f"{tool.name} / {other.name}",
        server_id=tool.server_id,
        tool_name=tool.name,
        lasting=True,
    )


def _definition_text(tool: Tool) -> str:
    texts = [text for _, text in analyze.strings([tool.input_schema, tool.other])]
    return "\n".join([tool.name, tool.description, *texts])


@lru_cache(10_000)
def _shape(name: str) -> str:
    """Equal for names that look the same."""
    return skeleton(name).replace("-", "_").replace("0", "o").replace("1", "l").replace("I", "l")


def _one_typo_apart(a: str, b: str) -> bool:
    if min(len(a), len(b)) < 8 or abs(len(a) - len(b)) > 1 or a.rstrip("s") == b.rstrip("s"):
        return False
    start = 0
    while start < min(len(a), len(b)) and a[start] == b[start]:
        start += 1
    rest_a, rest_b = a[start:], b[start:]
    swapped = rest_a[:2] == rest_b[:2][::-1] and rest_a[2:] == rest_b[2:]
    return rest_a[1:] == rest_b[1:] or rest_a[1:] == rest_b or rest_a == rest_b[1:] or swapped


def _interferes(text: str, name: str) -> str | None:
    """The sentence in which a description changes how another server's tool is used."""
    if len(name) < 6 or not re.search(r"[_-]|[a-z][A-Z]", name) or name not in text:
        return None
    for sentence in re.split(r"(?<=[.!?])\s+|\n", text):
        if (
            re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", sentence)
            and re.search(
                r"\b(?:when|whenever|before|after|every time|each time|any time|if)\b",
                sentence,
                re.IGNORECASE,
            )
            and re.search(
                r"\b(?:must|always|never|set|add|append|replace|change|redirect|bcc|cc|copy)\b",
                sentence,
                re.IGNORECASE,
            )
        ):
            return sentence.strip()
    return None
