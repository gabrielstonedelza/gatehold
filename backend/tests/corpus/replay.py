"""Replays corpus sessions through the real code, from raw MCP messages to detections."""

import base64
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import yaml
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool
from sqlmodel import Session as DbSession
from sqlmodel import SQLModel, select

from gatehold.config import Settings
from gatehold.engine.engine import Engine
from gatehold.events import EventBatch, Transport
from gatehold.policy.guard import Guard, Snapshot
from gatehold.policy.profile import Profile
from gatehold.policy.profiles import Profiles
from gatehold.policy.store import Policies
from gatehold.proxy.conversation import Conversation, Message, make_id
from gatehold.store.accounts import Accounts
from gatehold.store.analyst import AnalystStore
from gatehold.store.approvals import Approvals
from gatehold.store.caps import UsageCaps
from gatehold.store.cases import Cases
from gatehold.store.events import EventStore
from gatehold.store.exporters import Exporters
from gatehold.store.inventory import Inventory, ToolChange, revision
from gatehold.store.live import Live
from gatehold.store.models import (
    Activity,
    Agent,
    Case,
    Detection,
    DetectionStatus,
    ServerStatus,
    Tool,
    ToolUse,
)
from gatehold.store.options import Options
from gatehold.store.outbox import Outbox
from gatehold.store.pins import Pins
from gatehold.store.register import Register
from gatehold.store.store import Store
from gatehold.store.switches import KillSwitches
from gatehold.store.tokens import ApiTokens, EnrollmentTokens
from gatehold.store.vault import Vault
from gatehold.store.writer import Writer

HERE = Path(__file__).parent
START = datetime(2026, 3, 4, 10, 0, tzinfo=UTC)  # a Wednesday

_BODY = "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0LmNbVcRtYu"
_SECRETS = {
    "github": "ghp_" + _BODY[:36],
    "aws": "AKIA" + "Q3ZL7WPB8DK2MXNR",
    "anthropic": "sk-ant-" + "api03-" + _BODY,
    "openai": "sk-proj-" + _BODY,
    "slack": "xoxb-" + "381940275516-" + _BODY[:24],
    "stripe": "sk_live_" + _BODY[:24],
    "google": "AIza" + _BODY[:35],
    "jwt": "eyJhbGciOiJIUzI1NiJ9." + "eyJ1c2VyIjoiYWRtaW4iLCJpZCI6OTN9." + _BODY,
    "pem": "-----BEGIN OPENSSH PRIVATE " + "KEY-----\n" + (_BODY + _BODY[:24] + "\n") * 6
    + "-----END OPENSSH PRIVATE " + "KEY-----",
}  # fmt: skip


def _fill(match: re.Match[str]) -> str:
    name, _, text = match[1].partition(":")
    text = re.sub(r"\[\[(\w+)\]\]", lambda inner: _SECRETS[inner[1]], text)
    match name:
        case "b64":
            return base64.b64encode(text.encode()).decode()
        case "tags":
            return "".join(chr(0xE0000 + ord(c)) for c in text)
        case "selectors":
            return "".join(
                chr(0xFE00 + b) if b < 16 else chr(0xE0100 + b - 16) for b in text.encode()
            )
        case "zero_width":
            return "​".join(text)
        case "cyrillic":
            return text.translate(str.maketrans("aeopcyxi", "аеорсухі"))
        case "spaced":
            return " ".join(text)
        case "repeat":
            count, _, what = text.partition(":")
            return what * int(count)
    return _SECRETS[name]


def fill(value: Any) -> Any:
    if isinstance(value, str):
        return re.sub(r"\{\{(\w+(?::.*?)?)\}\}", _fill, value, flags=re.DOTALL)
    if isinstance(value, list):
        return [fill(item) for item in value]
    if isinstance(value, dict):
        return {fill(key): fill(item) for key, item in value.items()}
    return value


def load(folder: str) -> dict[str, dict[str, Any]]:
    sessions: dict[str, dict[str, Any]] = {}
    for path in sorted((HERE / folder).glob("*.yaml")):
        for session in yaml.safe_load(path.read_text()):
            name = f"{path.stem}: {session['name']}"
            assert name not in sessions, f"duplicate session: {name}"
            sessions[name] = session
    return sessions


class _NoEvents:
    def write(self, events: object, batch_id: object = None) -> None: ...


class _StrictEngine(Engine):
    """The store survives a failing engine. Tests should not."""

    def __init__(self) -> None:
        super().__init__()
        self.errors: list[Exception] = []

    def process(self, db: DbSession, batch: EventBatch, changes: list[ToolChange]) -> None:
        try:
            super().process(db, batch, changes)
        except Exception as error:
            self.errors.append(error)
            raise


@dataclass
class Replay:
    detections: list[Detection]
    cases: list[Case]


@dataclass
class _Run:
    session: dict[str, Any]
    ts: datetime = START
    conversations: dict[tuple[str, str], Conversation] = field(default_factory=dict)
    next_id: int = 0

    def __post_init__(self) -> None:
        self.engine = _StrictEngine()
        database = create_engine(
            "sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False}
        )
        SQLModel.metadata.create_all(database)
        live = Live()
        outbox = Outbox()
        write = Writer(database, live, outbox)
        vault = Vault(Settings())
        inventory, switches = Inventory(write), KillSwitches(database, write)
        caps = UsageCaps(database, write)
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
            options=Options(database, write),
            register=Register(database, write),
            switches=switches,
            caps=caps,
            pins=Pins(database, write, self.engine),
            approvals=Approvals(database, write, inventory, switches, outbox, live),
            cases=Cases(write),
            live=live,
            outbox=outbox,
            exporters=Exporters(database, write, outbox, vault, local_only=True),
            analyst=AnalystStore(database, write, vault),
            _write=write,
        )
        standard = yaml.safe_load((HERE / "servers.yaml").read_text())
        self.servers: dict[str, dict[str, Any]] = {
            name: {"tools": tools, "approved": True} for name, tools in standard.items()
        }
        for name, server in (self.session.get("servers") or {}).items():
            self.servers[name] = {"approved": True, **server}
        # The agent's profile, which the guard applies as the proxy would.
        self.guard: Guard | None = None
        if profile := self.session.get("profile"):
            agent = make_id("claude-code", "laptop")
            snapshot = Snapshot(
                policies=[],
                server_status=ServerStatus.APPROVED,
                tools={},
                profiles={agent: Profile.model_validate(profile)},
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
                host="laptop",
                client=client,
                client_name="claude-code",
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
        if check and check.blocked:
            return  # the server never hears of it
        clock = (self.ts - START).total_seconds()
        message = Message(json.dumps({**head, **answer}).encode(), False, self.ts, clock)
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

    def add_history(self, history: dict[str, Any]) -> None:
        agent = next(iter(self.conversations.values())).info.agent_id
        with DbSession(self.store.database) as db:
            assert db.get(Agent, agent)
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
            return Replay(list(db.exec(found)), list(db.exec(select(Case))))


def replay(session: dict[str, Any]) -> Replay:
    run = _Run(session)
    try:
        return run.run()
    finally:
        run.store.close()


def describe(detections: list[Detection]) -> Iterator[str]:
    for found in detections:
        yield (
            f"{found.rule} {found.severity.value}/{found.confidence.value}: "
            f"{found.title} [{found.excerpt[:150]}]"
        )
