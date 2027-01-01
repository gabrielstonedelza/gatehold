"""Inventory endpoints: agents, MCP servers and tools."""

from collections.abc import Iterator
from datetime import datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.api.auth import Admin, Principal, Viewer, check_step_up
from gatehold.control import ProfileMode, Reach, RiskLevel, SwitchScope, ToolApprovalState
from gatehold.engine.repositories import listed
from gatehold.events import Transport
from gatehold.policy.model import ToolState
from gatehold.store.inventory import ChangedError, Inventory, NotFoundError, revision
from gatehold.store.models import (
    Agent,
    AgentProfile,
    AgentRegister,
    ClientType,
    Detection,
    McpServer,
    ServerStatus,
    Session,
    Tool,
    ToolUse,
    ToolVersion,
    User,
    now,
)
from gatehold.store.models import ToolApproval as ToolApprovalRow
from gatehold.store.store import Store

router = APIRouter()


def _database(request: Request) -> Iterator[DbSession]:
    with DbSession(request.app.state.store.database) as db:
        yield db


def _inventory(request: Request) -> Inventory:
    inventory: Inventory = request.app.state.store.inventory
    return inventory


Db = Annotated[DbSession, Depends(_database)]
Changes = Annotated[Inventory, Depends(_inventory)]
Limit = Annotated[int, Query(ge=1, le=500)]
Offset = Annotated[int, Query(ge=0)]


class _View(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class AgentView(_View):
    id: str
    name: str
    client_type: ClientType
    host: str
    first_seen: datetime
    last_seen: datetime
    enrolled: bool | None = None
    """Whether it came with an enrollment token. Unknown when nothing asks for one."""


class AgentRow(AgentView):
    """An agent with what decides about it and who answers for it."""

    profile_mode: ProfileMode | None
    owner_email: str | None
    risk_level: RiskLevel | None
    needs_owner: bool
    denials_24h: int = 0
    """Calls that its profile denied in the last 24 hours."""
    caps: int = 0
    """Usage caps for this agent, or for all agents."""
    over_cap: bool = False
    """Over one of them now."""
    switch_id: str | None = None
    """An engaged kill switch that stops this agent."""


class ServerView(_View):
    id: str
    name: str
    transport: Transport
    command_or_url: str
    status: ServerStatus
    reach: Reach | None = None
    """Where it passes on what it is given. Nothing if no administrator said so."""
    code_host: str | None = None
    first_seen: datetime
    last_seen: datetime


class ToolView(_View):
    id: str
    server_id: str
    name: str
    description: str
    desc_hash: str
    version: int
    state: ToolState
    approval: ToolApprovalState
    """Of the current definition."""
    first_seen: datetime
    changed_at: datetime
    last_seen: datetime


class VersionView(_View):
    version: int
    desc_hash: str
    description: str
    input_schema: dict[str, Any]
    other: dict[str, Any]
    seen_at: datetime


class ServerDetail(ServerView):
    revision: str
    """Send this back when approving the server."""
    agents: list[AgentView]
    tools: list[ToolView]


class ToolDetail(ToolView):
    approved_hash: str | None
    agents: list[AgentView]
    versions: list[VersionView]
    """Newest first."""


class StatusChange(BaseModel):
    status: ServerStatus
    revision: str | None = None
    """Required to approve: the server's ``revision`` as reviewed."""
    reach: Reach | None = None
    """Where it passes on what it is given, which is asked together with the approval. If this is
    left out, what was said before stays."""


class ReachChange(BaseModel):
    reach: Reach | None
    code_host: Annotated[str, StringConstraints(max_length=253)] | None = None
    """Where its tools look for repositories, such as ``github.com``."""


class ToolDecision(BaseModel):
    desc_hash: str
    """Of the definition that was reviewed."""
    note: str = Field(default="", max_length=1000)


def _approval(db: DbSession, tool: Tool) -> ToolApprovalRow | None:
    return db.exec(
        select(ToolApprovalRow)
        .where(ToolApprovalRow.tool_id == tool.id)
        .where(ToolApprovalRow.tool_version_id == ToolVersion.id)
        .where(ToolVersion.desc_hash == tool.desc_hash)
    ).first()


def _tool_fields(tool: Tool, db: DbSession) -> dict[str, Any]:
    if tool.approved_hash is None:
        state = ToolState.NEW
    elif tool.approved_hash == tool.desc_hash:
        state = ToolState.APPROVED
    else:
        state = ToolState.CHANGED
    approval = _approval(db, tool)
    decided = approval.state if approval else ToolApprovalState.PENDING
    if state is ToolState.APPROVED:
        decided = ToolApprovalState.APPROVED
    return {**tool.model_dump(), "state": state, "approval": decided}


@router.get("/agents")
def list_agents(
    _: Viewer,
    db: Db,
    request: Request,
    limit: Limit = 100,
    offset: Offset = 0,
    needs_owner: bool | None = None,
) -> list[AgentRow]:
    store: Store = request.app.state.store
    denials = store.events.count_denials(now() - timedelta(hours=24))
    caps = store.caps.enabled()
    exceeded = {one.agent_id for one in store.caps.exceeded()}
    switches = {
        switch.target_id: switch.id
        for switch in store.switches.engaged()
        if switch.scope is SwitchScope.AGENT
    }
    owners = {user.id: user for user in db.exec(select(User))}
    rows = db.exec(
        select(Agent, AgentProfile, AgentRegister)
        .join(AgentProfile, col(AgentProfile.agent_id) == Agent.id, isouter=True)
        .join(AgentRegister, col(AgentRegister.agent_id) == Agent.id, isouter=True)
        .order_by(col(Agent.last_seen).desc(), Agent.id)
    ).all()
    found = []
    for agent, profile, entry in rows:
        learning = profile is not None and profile.mode is ProfileMode.LEARNING
        owner = owners.get(entry.owner_user_id or "") if entry else None
        unowned = owner is None or not owner.active
        if needs_owner is not None and unowned is not needs_owner:
            continue
        found.append(
            AgentRow(
                **AgentView.model_validate(agent).model_dump(),
                profile_mode=profile.mode if profile else None,
                owner_email=owner.email if owner else None,
                risk_level=entry.risk_level if entry else None,
                needs_owner=unowned,
                denials_24h=0 if learning else denials.get(agent.id, 0),
                caps=sum(cap.agent_id in (None, agent.id) for cap in caps),
                over_cap=agent.id in exceeded or None in exceeded,
                switch_id=switches.get(agent.id),
            )
        )
    return found[offset : offset + limit]


@router.get("/servers")
def list_servers(
    _: Viewer,
    db: Db,
    status: ServerStatus | None = None,
    limit: Limit = 100,
    offset: Offset = 0,
) -> list[ServerView]:
    query = select(McpServer).order_by(col(McpServer.last_seen).desc(), McpServer.id)
    if status is not None:
        query = query.where(McpServer.status == status)
    return [ServerView.model_validate(row) for row in db.exec(query.limit(limit).offset(offset))]


@router.get("/servers/{server_id}")
def get_server(server_id: str, _: Viewer, db: Db) -> ServerDetail:
    server = db.get(McpServer, server_id)
    if server is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    tools = db.exec(select(Tool).where(Tool.server_id == server_id).order_by(Tool.name)).all()
    users = select(Session.agent_id).where(Session.server_id == server_id)
    agents = db.exec(select(Agent).where(col(Agent.id).in_(users)).order_by(Agent.name))
    return ServerDetail(
        **server.model_dump(),
        revision=revision(tools),
        agents=[AgentView.model_validate(agent) for agent in agents],
        tools=[ToolView(**_tool_fields(tool, db)) for tool in tools],
    )


@router.patch("/servers/{server_id}")
def set_server_status(
    server_id: str,
    change: StatusChange,
    principal: Admin,
    inventory: Changes,
    db: Db,
    request: Request,
) -> ServerDetail:
    """Approve or block a server, or undo either.

    With ``reach``, an approval also says where the server passes on what it is given. That it
    keeps everything needs step-up, as for ``PUT /api/servers/{id}/reach``.

    Nothing reaches a blocked server any more. Running ``gatehold wrap`` processes follow within
    seconds.
    """
    server = db.get(McpServer, server_id)
    said = change.reach is not None and server is not None and change.reach is not server.reach
    if said and change.reach in (Reach.NOWHERE, Reach.OWN):
        check_step_up(request, principal)
    try:
        inventory.set_server_status(
            server_id, change.status, change.revision, actor=principal.actor
        )
        if said and server is not None:
            inventory.set_server_reach(
                server_id, change.reach, server.code_host, actor=principal.actor
            )
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    except ChangedError:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "The revision is missing or out of date. Review the server's tools again.",
        ) from None
    db.expire_all()
    return get_server(server_id, principal, db)


@router.put("/servers/{server_id}/reach")
def set_server_reach(
    server_id: str,
    change: ReachChange,
    principal: Admin,
    inventory: Changes,
    db: Db,
    request: Request,
) -> ServerDetail:
    """Say where a server passes on what it is given, for policies with ``sends``.

    Saying that nothing leaves needs step-up: such policies then let more calls through."""
    server = db.get(McpServer, server_id)
    if server is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    host = (change.code_host or "").strip().lower() or None
    if host and ((known := listed(host)) is None or known.path):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "Give only a host, such as github.com."
        )
    if (change.reach in (Reach.NOWHERE, Reach.OWN) and change.reach is not server.reach) or (
        host and host != server.code_host
    ):
        check_step_up(request, principal)
    inventory.set_server_reach(server_id, change.reach, host, actor=principal.actor)
    db.expire_all()
    return get_server(server_id, principal, db)


@router.get("/tools")
def list_tools(
    _: Viewer,
    db: Db,
    server_id: str | None = None,
    state: ToolState | None = None,
    limit: Limit = 100,
    offset: Offset = 0,
) -> list[ToolView]:
    """Most recently changed first."""
    query = select(Tool).order_by(col(Tool.changed_at).desc(), Tool.name, Tool.id)
    if server_id is not None:
        query = query.where(Tool.server_id == server_id)
    if state is ToolState.NEW:
        query = query.where(col(Tool.approved_hash).is_(None))
    elif state is ToolState.APPROVED:
        query = query.where(Tool.approved_hash == Tool.desc_hash)
    elif state is ToolState.CHANGED:
        query = query.where(Tool.approved_hash != Tool.desc_hash)
    tools = db.exec(query.limit(limit).offset(offset)).all()
    return [ToolView(**_tool_fields(tool, db)) for tool in tools]


@router.get("/tools/{tool_id}")
def get_tool(tool_id: str, _: Viewer, db: Db) -> ToolDetail:
    tool = db.get(Tool, tool_id)
    if tool is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    versions = db.exec(
        select(ToolVersion)
        .where(ToolVersion.tool_id == tool_id)
        .order_by(col(ToolVersion.version).desc())
    )
    users = select(ToolUse.agent_id).where(
        ToolUse.server_id == tool.server_id, ToolUse.tool_name == tool.name
    )
    agents = db.exec(select(Agent).where(col(Agent.id).in_(users)).order_by(Agent.name))
    return ToolDetail(
        **_tool_fields(tool, db),
        agents=[AgentView.model_validate(agent) for agent in agents],
        versions=[VersionView.model_validate(version) for version in versions],
    )


@router.post("/tools/{tool_id}/approve")
def approve_tool(
    tool_id: str, decision: ToolDecision, principal: Admin, inventory: Changes, db: Db
) -> ToolDetail:
    """Accept a tool's current definition."""
    return _decide(tool_id, decision, ToolApprovalState.APPROVED, principal, inventory, db)


@router.post("/tools/{tool_id}/reject")
def reject_tool(
    tool_id: str, decision: ToolDecision, principal: Admin, inventory: Changes, db: Db
) -> ToolDetail:
    """Refuse a tool's current definition. With tool approval enforced, agents can no longer see
    or call it."""
    return _decide(tool_id, decision, ToolApprovalState.REJECTED, principal, inventory, db)


class QueuedTool(ToolView):
    server_name: str
    approval_id: str | None
    waiting_since: datetime
    detection_ids: list[str]
    """Detections about this definition, such as GH-02."""


@router.get("/tool-approvals")
def list_tool_approvals(
    _: Viewer, db: Db, state: ToolApprovalState = ToolApprovalState.PENDING, limit: Limit = 100
) -> list[QueuedTool]:
    """Tools whose current definition is in this state, the longest waiting first."""
    rows = db.exec(
        select(Tool, McpServer, ToolApprovalRow)
        .where(Tool.server_id == McpServer.id)
        .where(ToolApprovalRow.tool_id == Tool.id)
        .where(ToolApprovalRow.tool_version_id == ToolVersion.id)
        .where(ToolVersion.desc_hash == Tool.desc_hash)
        .where(ToolApprovalRow.state == state)
        .order_by(col(ToolApprovalRow.created_at), Tool.name)
        .limit(limit)
    ).all()
    queued = []
    for tool, server, approval in rows:
        detections = db.exec(
            select(Detection.id).where(Detection.tool_approval_id == approval.id)
        ).all()
        queued.append(
            QueuedTool(
                **_tool_fields(tool, db),
                server_name=server.name,
                approval_id=approval.id,
                waiting_since=approval.created_at,
                detection_ids=list(detections),
            )
        )
    return queued


def _decide(
    tool_id: str,
    decision: ToolDecision,
    state: ToolApprovalState,
    principal: Principal,
    inventory: Inventory,
    db: DbSession,
) -> ToolDetail:
    try:
        inventory.decide_tool(
            tool_id, decision.desc_hash, state, actor=principal.actor, note=decision.note
        )
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    except ChangedError:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "The tool has changed again. Review it once more."
        ) from None
    return get_tool(tool_id, principal, db)
