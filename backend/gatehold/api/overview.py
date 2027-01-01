"""What the console needs beyond the individual resources."""

from datetime import date, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel
from sqlmodel import case, col, func, or_, select

from gatehold import __version__
from gatehold.api.auth import Admin, Viewer
from gatehold.api.detections import DetectionView
from gatehold.api.inventory import Db
from gatehold.config import Settings
from gatehold.control import ToolApprovalState
from gatehold.events import Decision, PolicyMode, Severity
from gatehold.store.coverage import policies_everywhere
from gatehold.store.models import (
    Agent,
    AgentRegister,
    Case,
    Detection,
    DetectionStatus,
    McpServer,
    ServerStatus,
    Tool,
    ToolApproval,
    ToolVersion,
    now,
)
from gatehold.store.store import Store

router = APIRouter()

DAYS = 14
SHOWN = 5


class Day(BaseModel):
    day: date
    """In UTC."""
    severities: dict[Severity, int]


class Hour(BaseModel):
    calls: int = 0
    blocked: int = 0


class BusyAgent(BaseModel):
    id: str
    name: str
    calls: int
    blocked: int


class Change(BaseModel):
    kind: Literal["tool_changed", "server_unapproved"]
    id: str
    name: str
    server: str
    ts: datetime


class Overview(BaseModel):
    """Counts of calls and agents are for the last 24 hours."""

    since: datetime
    mode: PolicyMode
    policies_everywhere: bool | None = None
    """Whether policies in force that depend on what was read before see everything that is
    connected. Missing if there are none."""
    open_detections: dict[Severity, int]
    active_agents: int
    calls: int
    blocked: int
    hours: list[Hour]
    """The last 24 hours, oldest first."""
    days: list[Day]
    attention: list[DetectionView]
    agents: list[BusyAgent]
    changes: list[Change]
    agents_without_owner: int = 0
    tools_awaiting_approval: int = 0
    pending_approvals: int = 0
    """Calls that wait for a person now."""
    kill_switches: int = 0
    """Engaged now."""
    blocked_code: int | None = None
    """Changes to code, in the last 24 hours. Missing without Code Guard."""


class Found(BaseModel):
    kind: Literal["agent", "server", "tool", "detection", "case"]
    id: str
    title: str
    about: str


class SettingsView(BaseModel):
    """Set in the configuration file or the environment, and only shown here."""

    version: str
    retention_days: int
    policies_path: str | None
    policy_on_failure: str
    console_url: str
    remote_servers: list[str]
    session_idle_minutes: int
    session_longest_hours: int
    step_up_minutes: int
    unenrolled_clients: str


@router.get("/overview")
def get_overview(_: Viewer, db: Db, request: Request) -> Overview:
    store: Store = request.app.state.store
    time = now()
    since = time - timedelta(hours=24)

    counts = store.events.count_calls(since)
    per_agent: dict[str, list[int]] = {}
    hours = [Hour() for _ in range(24)]
    for (agent_id, decision, index), number in counts.items():
        hour = hours[min(index, 23)]  # a clock that is ahead
        hour.calls += number
        hour.blocked += number if decision is Decision.BLOCK else 0
        total = per_agent.setdefault(agent_id, [0, 0])
        total[0] += number
        total[1] += number if decision is Decision.BLOCK else 0
    busiest = sorted(per_agent, key=lambda agent_id: -per_agent[agent_id][0])[:SHOWN]
    names = dict(db.exec(select(Agent.id, Agent.name).where(col(Agent.id).in_(busiest))).all())

    open_ones = select(Detection).where(Detection.status == DetectionStatus.OPEN)
    by_severity = db.exec(
        select(Detection.severity, func.count())
        .where(Detection.status == DetectionStatus.OPEN)
        .group_by(col(Detection.severity))
    ).all()
    worst_first = case(
        {severity.value: rank for rank, severity in enumerate(Severity)},
        value=col(Detection.severity),
    )
    first = (time - timedelta(days=DAYS - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    day = func.date(Detection.ts)
    daily: dict[date, dict[Severity, int]] = {
        (first + timedelta(days=n)).date(): dict.fromkeys(Severity, 0) for n in range(DAYS)
    }
    for text, level, number in db.exec(
        select(day, Detection.severity, func.count())
        .where(Detection.ts >= first)
        .group_by(day, col(Detection.severity))
    ):
        if (on := date.fromisoformat(text)) in daily:
            daily[on][Severity(level)] = number

    changed = db.exec(
        select(Tool, McpServer.name)
        .join(McpServer, col(McpServer.id) == Tool.server_id)
        .where(Tool.approved_hash != Tool.desc_hash)
        .order_by(col(Tool.changed_at).desc())
        .limit(SHOWN)
    )
    changes = [
        Change(kind="tool_changed", id=tool.id, name=tool.name, server=server, ts=tool.changed_at)
        for tool, server in changed
    ]
    unapproved = db.exec(
        select(McpServer)
        .where(McpServer.status == ServerStatus.UNAPPROVED)
        .order_by(col(McpServer.first_seen).desc())
        .limit(SHOWN)
    )
    changes += [
        Change(
            kind="server_unapproved",
            id=server.id,
            name=server.name,
            server=server.name,
            ts=server.first_seen,
        )
        for server in unapproved
    ]

    code = store.code.overview(since)["blocked"] if store.code.repos() else None

    return Overview(
        blocked_code=code,
        since=since,
        mode=PolicyMode.ENFORCE if store.policies.enforcing() else PolicyMode.MONITOR,
        policies_everywhere=policies_everywhere(store),
        open_detections={**dict.fromkeys(Severity, 0), **dict(by_severity)},
        active_agents=db.exec(
            select(func.count()).select_from(Agent).where(Agent.last_seen >= since)
        ).one(),
        calls=sum(counts.values()),
        blocked=sum(blocked for _, blocked in per_agent.values()),
        hours=hours,
        days=[Day(day=on, severities=severities) for on, severities in daily.items()],
        attention=[
            DetectionView.model_validate(row)
            for row in db.exec(
                open_ones.order_by(worst_first, col(Detection.updated_at).desc()).limit(SHOWN)
            )
        ],
        agents=[
            BusyAgent(
                id=agent_id,
                name=names.get(agent_id, agent_id),
                calls=per_agent[agent_id][0],
                blocked=per_agent[agent_id][1],
            )
            for agent_id in busiest
        ],
        changes=sorted(changes, key=lambda change: change.ts, reverse=True)[:SHOWN],
        agents_without_owner=sum(
            owner is None or not owner.active for _, owner in store.register.everyone().values()
        )
        + db.exec(
            select(func.count())
            .select_from(Agent)
            .where(col(Agent.id).not_in(select(AgentRegister.agent_id)))
        ).one(),
        pending_approvals=store.approvals.pending(),
        kill_switches=len(store.switches.engaged()),
        tools_awaiting_approval=db.exec(
            select(func.count())
            .select_from(ToolApproval)
            .where(ToolApproval.state == ToolApprovalState.PENDING)
            .where(ToolApproval.tool_version_id == ToolVersion.id)
            .where(ToolVersion.tool_id == Tool.id)
            .where(ToolVersion.desc_hash == Tool.desc_hash)
        ).one(),
    )


@router.get("/search")
def search(
    _: Viewer, db: Db, q: Annotated[str, Query(min_length=1, max_length=100)]
) -> list[Found]:
    """Finds agents, servers, tools, detections and cases by name, title or id."""
    found: list[Found] = []

    def look(kind: Any, query: Any, *columns: Any) -> None:
        matching = or_(*(col(column).icontains(q, autoescape=True) for column in columns))
        for item_id, title, about in db.exec(query.where(matching).limit(SHOWN)):
            found.append(Found(kind=kind, id=item_id, title=title, about=str(about)))

    look("agent", select(Agent.id, Agent.name, Agent.host), Agent.name, Agent.id)
    look("server", select(McpServer.id, McpServer.name, McpServer.status), McpServer.name)
    look(
        "tool",
        select(Tool.id, Tool.name, McpServer.name).join(
            McpServer, col(McpServer.id) == Tool.server_id
        ),
        Tool.name,
    )
    look(
        "detection",
        select(Detection.id, Detection.title, Detection.class_code).order_by(
            col(Detection.updated_at).desc()
        ),
        Detection.title,
        Detection.class_code,
        Detection.id,
    )
    look(
        "case",
        select(Case.id, Case.title, Case.status).order_by(col(Case.updated_at).desc()),
        Case.title,
        Case.id,
    )
    return found


@router.get("/settings")
def get_settings(_: Admin, request: Request) -> SettingsView:
    settings: Settings = request.app.state.settings
    return SettingsView(
        version=__version__,
        retention_days=settings.retention_days,
        policies_path=str(settings.policies) if settings.policies else None,
        policy_on_failure=settings.policy_on_failure,
        console_url=settings.console_origin,
        remote_servers=sorted(settings.servers),
        session_idle_minutes=settings.session_idle_minutes,
        session_longest_hours=settings.session_longest_hours,
        step_up_minutes=settings.step_up_minutes,
        unenrolled_clients=settings.unenrolled_clients,
    )
