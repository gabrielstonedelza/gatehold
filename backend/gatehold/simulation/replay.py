"""Replays an MCP session, from raw messages to detections, without touching anything real.

Everything is kept in memory: a database of its own, and no events written. The servers do not
exist; their answers are part of the session. A guard decides about each call as the proxy would,
and a call that it stops never reaches the server.
"""

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from importlib import resources
from pathlib import Path
from typing import Any, cast

import yaml
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool
from sqlmodel import Session as DbSession
from sqlmodel import SQLModel, select

from gatehold.config import Settings
from gatehold.engine.engine import Engine
from gatehold.events import Decision, EventBatch, Transport
from gatehold.policy.guard import Guard, Snapshot
from gatehold.policy.profile import Profile
from gatehold.policy.profiles import Profiles
from gatehold.policy.store import Policies
from gatehold.policy.window import Window
from gatehold.proxy.conversation import Conversation, Message, make_id
from gatehold.simulation.fixtures import fill
from gatehold.store.accounts import Accounts
from gatehold.store.analyst import AnalystStore
from gatehold.store.approvals import Approvals
from gatehold.store.caps import UsageCaps
from gatehold.store.cases import Cases
from gatehold.store.code import Code
from gatehold.store.events import EventStore
from gatehold.store.exporters import Exporters
from gatehold.store.governance import Reports, Simulations
from gatehold.store.grants import Grants
from gatehold.store.inventory import Inventory, ToolChange, revision
from gatehold.store.live import Live
from gatehold.store.models import (
    Activity,
    Agent,
    AgentProfile,
    Case,
    Detection,
    DetectionStatus,
    ServerStatus,
    Tool,
    ToolUse,
)
from gatehold.store.options import Options
from gatehold.store.outbox import Outbox
from gatehold.store.packages import Packages
from gatehold.store.pins import Pins
from gatehold.store.register import Register
from gatehold.store.reviews import Reviews
from gatehold.store.storage import Storage
from gatehold.store.store import Store
from gatehold.store.switches import KillSwitches
from gatehold.store.tokens import ApiTokens, EnrollmentTokens
from gatehold.store.vault import Vault
from gatehold.store.writer import Writer

START = datetime(2026, 3, 4, 10, 0, tzinfo=UTC)  # a Wednesday
AGENT, HOST = "claude-code", "laptop"
AGENT_ID = make_id(AGENT, HOST)
"""The agent that every session is replayed as."""

GuardFor = Callable[[str], Snapshot]
"""What is in force for a server, by its name in the session."""


def standard_servers() -> dict[str, Any]:
    """The servers that sessions use unless they say otherwise, with their tools."""
    text = resources.files("gatehold.simulation").joinpath("servers.yaml").read_text("utf-8")
    servers: dict[str, Any] = yaml.safe_load(text)
    return servers


class _NoEvents:
    def write(self, events: object, batch_id: object = None) -> None: ...


class _StrictEngine(Engine):
    """The store survives a failing engine. A replay should not."""

    def __init__(self, probing_denials: int | None = None) -> None:
        if probing_denials is None:
            super().__init__()
        else:
            super().__init__(probing_denials=probing_denials)
        self.errors: list[Exception] = []

    def process(self, db: DbSession, batch: EventBatch, changes: list[ToolChange]) -> None:
        try:
            super().process(db, batch, changes)
        except Exception as error:
            self.errors.append(error)
            raise


@dataclass(frozen=True)
class Step:
    """A tool call of the session, and what the guard decided about it."""

    server: str
    tool: str
    decision: Decision
    stopped: bool
    """Blocked, or held for a person: either way, it did not reach the server by itself."""
    held: bool
    policy: str | None
    rule: str | None
    """The profile or grant rule that matched."""
    message: str
    event_id: str | None


@dataclass
class Replay:
    detections: list[Detection]
    cases: list[Case]
    steps: list[Step] = field(default_factory=list)


@dataclass
class Run:
    """``guard_for`` decides about calls as the live configuration would. Without it, only a
    ``profile`` in the session is applied, and calls held for approval go through."""

    session: dict[str, Any]
    guard_for: GuardFor | None = None
    probing_denials: int | None = None
    ts: datetime = START
    conversations: dict[tuple[str, str], Conversation] = field(default_factory=dict)
    windows: dict[str, Window] = field(default_factory=dict)
    """What each running copy of the agent has read, which its servers' guards share."""
    next_id: int = 0
    steps: list[Step] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.engine = _StrictEngine(self.probing_denials)
        database = create_engine(
            "sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False}
        )
        SQLModel.metadata.create_all(database)
        live = Live()
        outbox = Outbox()
        storage = Storage(Path())  # in memory: nothing is saved
        write = Writer(database, live, outbox, storage)
        vault = Vault(Settings())
        inventory, switches = Inventory(write), KillSwitches(database, write)
        caps = UsageCaps(database, write)
        approvals = Approvals(database, write, inventory, switches, outbox, live)
        options = Options(database, write)
        self.store = Store(
            database=database,
            events=cast(EventStore, _NoEvents()),
            inventory=inventory,
            engine=self.engine,
            policies=Policies(database, write, None),
            accounts=Accounts(database, write, vault),
            api_tokens=ApiTokens(database, write),
            enrollment=EnrollmentTokens(database, write),
            profiles=Profiles(database, write, {}),
            grants=Grants(database, write),
            simulations=Simulations(database, write),
            reports=Reports(database, write, options, Path()),
            options=options,
            register=Register(database, write),
            switches=switches,
            caps=caps,
            pins=Pins(database, write, self.engine),
            approvals=approvals,
            cases=Cases(write),
            code=Code(
                database,
                write,
                inventory,
                self.engine,
                approvals,
                switches,
                Packages(database, write, options),
                Path("code-guard.key"),  # read by nothing here: a session has no changes to code
            ),
            reviews=Reviews(database, write, self.engine, options),
            live=live,
            outbox=outbox,
            exporters=Exporters(database, write, outbox, vault, local_only=True),
            analyst=AnalystStore(database, write, vault),
            storage=storage,
            _write=write,
        )
        standard = standard_servers()
        self.servers: dict[str, dict[str, Any]] = {
            name: {"tools": tools, "approved": True} for name, tools in standard.items()
        }
        for name, server in (self.session.get("servers") or {}).items():
            self.servers[name] = {"approved": True, **server}
        # The agent's profile, which the guard applies as the proxy would.
        self.guard: Guard | None = None
        if self.guard_for is not None:
            self.guard = Guard(self.guard_for, "closed")
        elif profile := self.session.get("profile"):
            snapshot = Snapshot(
                policies=[],
                server_status=ServerStatus.APPROVED,
                tools={},
                profiles={AGENT_ID: Profile.model_validate(profile)},
            )
            self.guard = Guard(lambda _: snapshot, "closed")

    def exchange(
        self, server: str, client: str, method: str, params: Any, answer: dict[str, Any]
    ) -> None:
        conversation = self.conversations.setdefault(
            (server, client),
            Conversation(
                server_id=server,
                server_name=server,
                transport=Transport.STDIO,
                target=f"run {server}",
                host=HOST,
                client=client,
                client_name=AGENT,
                window=self.windows.setdefault(client, Window()),
            ),
        )
        self.next_id += 1
        head = {"jsonrpc": "2.0", "id": self.next_id}
        request = json.dumps({**head, "method": method, "params": params}).encode()
        check = self.guard.check(request, conversation) if self.guard else None
        clock = (self.ts - START).total_seconds()
        rulings = check.rulings if check else ()
        self.store.add(conversation.observe(Message(request, True, self.ts, clock, rulings)))
        self.ts += timedelta(milliseconds=200)
        waits = check is not None and check.held is not None
        held = waits and self.guard_for is not None
        if check and method == "tools/call":
            ruling = next((r for r in check.rulings if r.ref), None)
            if ruling is not None:
                self.steps.append(
                    Step(
                        server=server,
                        tool=params["name"],
                        decision=ruling.decision,
                        stopped=check.blocked or held,
                        held=held,
                        policy=ruling.policy,
                        rule=ruling.matched_rule_id,
                        message=ruling.message
                        or (ruling.approval.reason if ruling.approval else ""),
                        event_id=ruling.ref,
                    )
                )
        if check and (check.blocked or held):
            return  # the server never hears of it
        clock = (self.ts - START).total_seconds()
        raw = json.dumps({**head, **answer}).encode()
        if self.guard:
            if waits:  # only while calls held for approval go through
                self.guard.passed(request, conversation)
            self.guard.learn(raw, conversation)
        message = Message(raw, False, self.ts, clock)
        self.store.add(conversation.observe(message))
        self.ts += timedelta(milliseconds=200)

    def list_tools(self, server: str, client: str, tools: dict[str, Any]) -> None:
        listed = []
        for name, about in tools.items():
            about = about if isinstance(about, dict) else {"description": about}
            listed.append({"name": name, "inputSchema": {"type": "object"}, **about})
        answer = {"result": {"tools": fill(listed)}}
        self.exchange(server, client, "tools/list", {}, answer)

    def connect(self, server: str, client: str) -> None:
        about = self.servers[server]
        self.list_tools(server, client, about["tools"])
        if about["approved"] and (server, "approved") not in self.conversations:
            with DbSession(self.store.database) as db:
                tools = db.exec(select(Tool).where(Tool.server_id == server)).all()
            self.store.inventory.set_server_status(
                server, ServerStatus.APPROVED, revision(tools), actor="test"
            )
        if about.get("blocked"):
            self.store.inventory.set_server_status(server, ServerStatus.BLOCKED, actor="test")

    def store_mode(self) -> None:
        """The engine asks the store whether the profile that the guard applies only learns."""
        if self.guard_for is not None:
            profile = self.guard_for(next(iter(self.servers))).profiles.get(AGENT_ID)
        else:
            given = self.session.get("profile")
            profile = Profile.model_validate(given) if given else None
        if profile is None:
            return
        with DbSession(self.store.database) as db:
            db.add(AgentProfile(agent_id=AGENT_ID, mode=profile.mode))
            db.commit()

    def add_history(self, history: dict[str, Any]) -> None:
        agent = next(iter(self.conversations.values())).info.agent_id
        with DbSession(self.store.database) as db:
            if db.get(Agent, agent) is None:
                raise ValueError("history needs the agent to have been seen")
            for day in range(1, history["days"] + 1):
                for hour in history["hours"]:
                    when = (START - timedelta(days=day)).replace(hour=hour)
                    db.add(Activity(agent_id=agent, hour=when, calls=history["calls"]))
            for tool in history.get("tools", []):
                server, name = tool.split(".")
                before = START - timedelta(days=history["days"])
                db.add(ToolUse(agent_id=agent, server_id=server, tool_name=name, first_used=before))
            db.commit()

    def run(self) -> Replay:
        steps = self.session["steps"]
        # A server's tools are known, and approved, before it is used.
        used = [next(iter(step)).split(".")[0] for step in steps if "retool" not in step]
        used += [name for step in steps for name in step.get("retool", {})]
        for server in [*used, *(self.session.get("servers") or {})]:
            if not any(known == server for known, _ in self.conversations):
                self.connect(server, "process 1")
        self.store_mode()
        if history := self.session.get("history"):
            self.add_history(history)
        self.ts = START + timedelta(hours=self.session.get("hour", START.hour) - START.hour)
        for step in steps:
            client = step.get("client", "process 1")
            for _ in range(step.get("times", 1)):
                self.ts += timedelta(seconds=step.get("seconds", 5))
                if "retool" in step:
                    for server, tools in step["retool"].items():
                        self.list_tools(server, client, tools)
                    continue
                (call, arguments), *_ = step.items()
                server, tool = call.split(".")
                result = fill(step.get("result", "OK"))
                text = result if isinstance(result, str) else json.dumps(result)
                answer = {"content": [{"type": "text", "text": text}]}
                if step.get("error"):
                    answer["isError"] = True  # type: ignore[assignment]
                params = {"name": tool, "arguments": fill(arguments)}
                self.exchange(server, client, "tools/call", params, {"result": answer})
        if self.engine.errors:
            raise self.engine.errors[0]
        with DbSession(self.store.database, expire_on_commit=False) as db:
            # Approving a server settles what was reported while it was being connected.
            found = select(Detection).where(Detection.status == DetectionStatus.OPEN)
            return Replay(list(db.exec(found)), list(db.exec(select(Case))), self.steps)


def replay(session: dict[str, Any], guard_for: GuardFor | None = None, **more: Any) -> Replay:
    run = Run(session, guard_for, **more)
    try:
        return run.run()
    finally:
        run.store.close()
