"""Inventory endpoints: agents, MCP servers and tools."""

from collections.abc import Iterator
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.api.auth import Admin, Viewer
from gatehold.events import Transport
from gatehold.policy.model import ToolState
from gatehold.store.inventory import ChangedError, Inventory, NotFoundError, revision
from gatehold.store.models import (
    Agent,
    ClientType,
    McpServer,
    ServerStatus,
    Session,
    Tool,
    ToolUse,
    ToolVersion,
)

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


class ServerView(_View):
    id: str
    name: str
    transport: Transport
    command_or_url: str
    status: ServerStatus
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


class ToolApproval(BaseModel):
    desc_hash: str
    """Of the definition that was reviewed."""


def _tool_fields(tool: Tool) -> dict[str, Any]:
    if tool.approved_hash is None:
        state = ToolState.NEW
    elif tool.approved_hash == tool.desc_hash:
        state = ToolState.APPROVED
    else:
        state = ToolState.CHANGED
    return {**tool.model_dump(), "state": state}


@router.get("/agents")
def list_agents(_: Viewer, db: Db, limit: Limit = 100, offset: Offset = 0) -> list[AgentView]:
    agents = db.exec(
        select(Agent).order_by(col(Agent.last_seen).desc(), Agent.id).limit(limit).offset(offset)
    )
    return [AgentView.model_validate(agent) for agent in agents]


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
        tools=[ToolView(**_tool_fields(tool)) for tool in tools],
    )


@router.patch("/servers/{server_id}")
def set_server_status(
    server_id: str, change: StatusChange, principal: Admin, inventory: Changes, db: Db
) -> ServerDetail:
    """Approve or block a server, or undo either.

    Nothing reaches a blocked server any more. Running ``gatehold wrap`` processes follow within
    seconds.
    """
    try:
        inventory.set_server_status(
            server_id, change.status, change.revision, actor=principal.actor
        )
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    except ChangedError:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "The revision is missing or out of date. Review the server's tools again.",
        ) from None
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
    return [ToolView(**_tool_fields(tool)) for tool in db.exec(query.limit(limit).offset(offset))]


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
        **_tool_fields(tool),
        agents=[AgentView.model_validate(agent) for agent in agents],
        versions=[VersionView.model_validate(version) for version in versions],
    )


@router.post("/tools/{tool_id}/approve")
def approve_tool(
    tool_id: str, approval: ToolApproval, principal: Admin, inventory: Changes, db: Db
) -> ToolDetail:
    """Accept a tool's current definition."""
    try:
        inventory.approve_tool(tool_id, approval.desc_hash, actor=principal.actor)
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    except ChangedError:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "The tool has changed again. Review it once more."
        ) from None
    return get_tool(tool_id, principal, db)
