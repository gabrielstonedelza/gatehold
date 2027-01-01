"""The inventory of agents, MCP servers and tools, built from what the proxy sees."""

import hashlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime

import structlog
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.control import Reach, ToolApprovalState
from gatehold.events import Direction, EventBatch, SessionInfo, ToolDefinition, client_type
from gatehold.store import audit
from gatehold.store.models import (
    Agent,
    Detection,
    DetectionStatus,
    McpServer,
    ServerStatus,
    Session,
    Tool,
    ToolApproval,
    ToolUse,
    ToolVersion,
    now,
)
from gatehold.store.writer import Writer

log = structlog.get_logger(__name__)


class NotFoundError(Exception):
    pass


class ChangedError(Exception):
    """What was reviewed is no longer what is there."""


def revision(tools: Iterable[Tool]) -> str:
    """Identifies the current definitions of all of a server's tools."""
    lines = sorted(f"{tool.id} {tool.desc_hash}" for tool in tools)
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


@dataclass(frozen=True)
class ToolChange:
    """A tool that is new, or that has a different definition than before."""

    tool_id: str
    ts: datetime
    approved: bool
    """Whether someone had approved the previous definition, or an earlier one."""
    approval_id: str | None = None
    """The approval that the new definition waits for."""


class Inventory:
    def __init__(self, write: Writer, changed: Callable[[], None] = lambda: None) -> None:
        """``changed`` is called after a server or tool was approved or blocked."""
        self._changed = changed
        self._write = write
        self.on_new_agent: Callable[[DbSession, Agent], None] = lambda db, agent: None
        """Given each agent that appears for the first time, before it is stored."""
        self.new_agents = 0
        """How many agents the last ``record`` added."""

    def record(self, db: DbSession, batch: EventBatch) -> list[ToolChange]:
        """Update the inventory. Batches can arrive late, twice, or out of order."""
        changes: list[ToolChange] = []
        self.new_agents = 0
        for info in batch.sessions:
            self._record_session(db, info, batch)
        db.flush()
        for event in batch.events:
            if event.tool_name and event.direction is Direction.REQUEST:
                self._record_use(db, event.agent_id, event.server_id, event.tool_name, event.ts)
        for tool_list in batch.tool_lists:
            for definition in tool_list.tools:
                change = self._record_tool(db, tool_list.server_id, definition, tool_list.ts)
                if change:
                    changes.append(change)
        return changes

    def _record_session(self, db: DbSession, info: SessionInfo, batch: EventBatch) -> None:
        times = [
            event.ts
            for event in batch.events
            if event.session_id == info.session_id and event.agent_id == info.agent_id
        ]
        first = min(times, default=info.ended_at or now())
        last = max(times, default=first)

        self.see_agent(
            db, info.agent_id, info.agent_name, info.host, first, last, enrolled=info.enrolled
        )
        server = db.get(McpServer, info.server_id) or McpServer(
            id=info.server_id,
            name=info.server_name,
            transport=info.transport,
            command_or_url=info.target,
            first_seen=first,
            last_seen=last,
        )
        server.first_seen = min(server.first_seen, first)
        server.last_seen = max(server.last_seen, last)
        db.add(server)
        db.flush()  # the session refers to both

        session = db.get(Session, info.session_id) or Session(
            id=info.session_id,
            agent_id=info.agent_id,
            server_id=info.server_id,
            started_at=first,
            transport=info.transport,
        )
        session.agent_id = info.agent_id  # known only once the client gives its name
        session.started_at = min(session.started_at, first)
        session.ended_at = info.ended_at or session.ended_at
        session.client = info.client or session.client
        session.workspace = info.workspace or session.workspace
        session.last_seen = max(session.last_seen or last, last)
        db.add(session)

    def see_agent(
        self,
        db: DbSession,
        agent_id: str,
        name: str,
        host: str,
        first: datetime,
        last: datetime,
        *,
        enrolled: bool | None = None,
    ) -> Agent:
        agent = db.get(Agent, agent_id)
        if agent is None:
            agent = Agent(
                id=agent_id,
                name=name,
                client_type=client_type(name),
                host=host,
                first_seen=first,
                last_seen=last,
            )
            db.add(agent)
            db.flush()
            self.on_new_agent(db, agent)
            self.new_agents += 1
        if enrolled is not None:
            agent.enrolled = enrolled
        agent.first_seen = min(agent.first_seen, first)
        agent.last_seen = max(agent.last_seen, last)
        db.add(agent)
        return agent

    @staticmethod
    def _record_use(db: DbSession, agent: str, server: str, tool: str, ts: datetime) -> None:
        use = db.get(ToolUse, (agent, server, tool)) or ToolUse(
            agent_id=agent, server_id=server, tool_name=tool, first_used=ts, last_used=ts
        )
        use.first_used = min(use.first_used, ts)
        use.last_used = max(use.last_used, ts)
        db.add(use)
        db.flush()

    @staticmethod
    def _record_tool(
        db: DbSession, server_id: str, definition: ToolDefinition, ts: datetime
    ) -> ToolChange | None:
        content = definition.model_dump(exclude={"name"})
        tool = db.exec(
            select(Tool).where(Tool.server_id == server_id, Tool.name == definition.name)
        ).first()
        if tool is None:
            tool = Tool(
                server_id=server_id,
                name=definition.name,
                first_seen=ts,
                changed_at=ts,
                last_seen=ts,
                **content,
            )
            db.add(tool)
            db.flush()
            first = ToolVersion(tool_id=tool.id, version=1, seen_at=ts, **content)
            db.add(first)
            db.flush()
            approval = ToolApproval(tool_id=tool.id, tool_version_id=first.id, created_at=ts)
            db.add(approval)
            db.flush()
            return ToolChange(tool.id, ts, approved=False, approval_id=approval.id)

        version = db.exec(
            select(ToolVersion).where(
                ToolVersion.tool_id == tool.id, ToolVersion.desc_hash == definition.desc_hash
            )
        ).first()
        approval_id = None
        if version is None:
            newest = db.exec(
                select(ToolVersion.version)
                .where(ToolVersion.tool_id == tool.id)
                .order_by(col(ToolVersion.version).desc())
            ).first()
            version = ToolVersion(tool_id=tool.id, version=(newest or 0) + 1, seen_at=ts, **content)
            db.add(version)
            db.flush()
            approval = ToolApproval(tool_id=tool.id, tool_version_id=version.id, created_at=ts)
            db.add(approval)
            approval_id = approval.id
        version.seen_at = min(version.seen_at, ts)
        db.add(version)

        change = None
        tool.first_seen = min(tool.first_seen, ts)
        if ts >= tool.last_seen:  # otherwise a late batch, which only adds to the history
            tool.last_seen = ts
            if tool.desc_hash != definition.desc_hash:
                log.warning(
                    "tool_definition_changed", tool=tool.id, server=server_id, name=tool.name
                )
                tool.sqlmodel_update(content)
                tool.version = version.version
                tool.changed_at = ts
                approved = tool.approved_hash not in (None, tool.desc_hash)
                change = ToolChange(tool.id, ts, approved=approved, approval_id=approval_id)
        db.add(tool)
        db.flush()
        return change

    def set_server_reach(
        self, server_id: str, reach: Reach | None, code_host: str | None = None, *, actor: str
    ) -> None:
        with self._write() as db:
            server = db.get(McpServer, server_id)
            if server is None:
                raise NotFoundError
            server.reach, server.code_host = reach, code_host
            db.add(server)
            audit.record(
                db,
                actor,
                "server.set_reach",
                f"server:{server_id}",
                name=server.name,
                reach=reach.value if reach else None,
                code_host=code_host,
            )
        self._changed()

    def set_server_status(
        self, server_id: str, status: ServerStatus, reviewed: str | None = None, *, actor: str
    ) -> None:
        """Approving a server also approves its tools as they are now. ``reviewed`` is the
        ``revision`` that the person looked at, so that a change in the meantime is not approved
        unseen."""
        with self._write() as db:
            server = db.get(McpServer, server_id)
            if server is None:
                raise NotFoundError
            if status is ServerStatus.APPROVED:
                tools = db.exec(select(Tool).where(Tool.server_id == server_id)).all()
                if revision(tools) != reviewed:
                    raise ChangedError
                for tool in tools:
                    _decide(db, tool, ToolApprovalState.APPROVED, actor)
            server.status = status
            db.add(server)
            if status is ServerStatus.APPROVED:
                settled = select(Detection).where(
                    col(Detection.rule).in_(["GH-07.unapproved_server", "GH-08.collision"]),
                    Detection.server_id == server_id,
                    Detection.status == DetectionStatus.OPEN,
                )
                for detection in db.exec(settled):
                    detection.status = DetectionStatus.RESOLVED
                    db.add(detection)
            audit.record(
                db,
                actor,
                "server.set_status",
                f"server:{server_id}",
                name=server.name,
                status=status.value,
            )
        self._changed()

    def approve_tool(self, tool_id: str, desc_hash: str, *, actor: str, note: str = "") -> None:
        self.decide_tool(tool_id, desc_hash, ToolApprovalState.APPROVED, actor=actor, note=note)

    def decide_tool(
        self, tool_id: str, desc_hash: str, state: ToolApprovalState, *, actor: str, note: str = ""
    ) -> None:
        """Approve or reject a tool's current definition, which ``desc_hash`` names as it was
        reviewed."""
        with self._write() as db:
            tool = db.get(Tool, tool_id)
            if tool is None:
                raise NotFoundError
            if tool.desc_hash != desc_hash:
                raise ChangedError
            _decide(db, tool, state, actor, note)
            action = "tool.approve" if state is ToolApprovalState.APPROVED else "tool.reject"
            audit.record(
                db, actor, action, f"tool:{tool_id}", name=tool.name, desc_hash=desc_hash, note=note
            )
        self._changed()


def _decide(
    db: DbSession, tool: Tool, state: ToolApprovalState, actor: str, note: str = ""
) -> None:
    """For the tool's current definition."""
    version = db.exec(
        select(ToolVersion).where(
            ToolVersion.tool_id == tool.id, ToolVersion.desc_hash == tool.desc_hash
        )
    ).one()
    approval = db.exec(
        select(ToolApproval).where(ToolApproval.tool_version_id == version.id)
    ).first() or ToolApproval(tool_id=tool.id, tool_version_id=version.id)
    approval.state = state
    approval.decided_by = actor
    approval.decided_at = now()
    approval.note = note[:1000]
    db.add(approval)
    if state is ToolApprovalState.APPROVED:
        tool.approved_hash = tool.desc_hash
    elif tool.approved_hash == tool.desc_hash:
        tool.approved_hash = None
    db.add(tool)
