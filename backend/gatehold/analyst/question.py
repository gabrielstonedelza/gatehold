"""Questions in plain English. The model only translates the question into a ``Query``. It sees
nothing that was recorded, and the query runs here."""

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import Engine
from sqlmodel import Session as DbSession
from sqlmodel import col, func, or_, select

from gatehold.engine.engine import CLASSES
from gatehold.events import Decision, Severity
from gatehold.store.events import EventStore
from gatehold.store.models import Agent, Detection, DetectionStatus, McpServer

SHOWN = 50

Group = Literal["none", "agent", "server", "tool", "day", "decision", "severity", "class"]


class Query(BaseModel):
    """An empty text, an empty list and ``any`` mean that it does not matter."""

    model_config = ConfigDict(extra="forbid")

    answerable: bool
    reason: str = Field(max_length=1000)
    """Why it cannot be answered, if so."""
    about: Literal["calls", "detections"]
    agent: str = Field(max_length=200)
    server: str = Field(max_length=200)
    tool: str = Field(max_length=200)
    text: str = Field(max_length=200)
    tag: str = Field(max_length=200)
    decision: Literal["any", "allow", "alert", "block"]
    severities: list[Severity] = Field(max_length=5)
    detection_class: str = Field(max_length=10)
    status: Literal["any", "open", "false_positive", "resolved"]
    since: str = Field(max_length=40)
    until: str = Field(max_length=40)
    group_by: Group


def _enum(values: list[str]) -> dict[str, Any]:
    return {"type": "string", "enum": values}


# Written out, because providers support only a part of JSON Schema.
SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "answerable": {"type": "boolean"},
        "reason": {"type": "string"},
        "about": _enum(["calls", "detections"]),
        "agent": {"type": "string"},
        "server": {"type": "string"},
        "tool": {"type": "string"},
        "text": {"type": "string"},
        "tag": {"type": "string"},
        "decision": _enum(["any", "allow", "alert", "block"]),
        "severities": {"type": "array", "items": _enum([s.value for s in Severity])},
        "detection_class": _enum(["any", *sorted(CLASSES)]),
        "status": _enum(["any", "open", "false_positive", "resolved"]),
        "since": {"type": "string"},
        "until": {"type": "string"},
        "group_by": _enum(
            ["none", "agent", "server", "tool", "day", "decision", "severity", "class"]
        ),
    },
    "required": [
        "answerable",
        "reason",
        "about",
        "agent",
        "server",
        "tool",
        "text",
        "tag",
        "decision",
        "severities",
        "detection_class",
        "status",
        "since",
        "until",
        "group_by",
    ],
    "additionalProperties": False,
}

SYSTEM = f"""\
Gatehold records what AI agents do through MCP servers and their tools, and reports what looks \
dangerous. Translate the question of a security analyst into a query on those records. You do not \
see the records: the query is run elsewhere, and the analyst sees the result.

A query is about one of two things:
- calls: tool calls that agents made. Can be limited by agent, server, tool, text, tag, decision \
(what the policies said) and time. Can be grouped by agent, server, tool, day or decision.
- detections: what Gatehold found suspicious. Can be limited by agent, server, tool, text, \
severities, detection_class, status and time. Can be grouped by agent, server, tool, day, severity \
or class.

Fields:
- agent, server, tool and text match if the name or content contains them, whatever the case. Use \
the shortest distinctive part, such as "mail" for tools that send email.
- tag is the beginning of a label on a call: "secret:" if it contained a credential, "secret:" \
followed by a kind such as github_token or aws_access_key, "source:" if it read something \
sensitive, "sink:" if it sent something out, "sink:" followed by email, http, git, url or \
repository for one way of doing so.
- detection_class: {"; ".join(f"{code} {about.name}" for code, about in sorted(CLASSES.items()))}.
- since and until are times in UTC such as 2026-01-31T00:00:00Z. until is not included.
- Use "" or "any" or an empty list for what the question does not mention. Use "none" for group_by \
unless the question asks how something is distributed, or which one has the most.

If no query can answer the question, or it is not about these records, set answerable to false and \
say why in reason, in one sentence. Otherwise leave reason empty."""


def message(question: str, time: datetime) -> str:
    return f"It is now {time.astimezone(UTC):%A %Y-%m-%dT%H:%M:%SZ}.\n\nQuestion: {question}"


class Row(BaseModel):
    """A call or a detection."""

    id: str
    ts: datetime
    title: str
    agent: str
    server: str
    label: str
    """What was decided about a call, or how severe a detection is."""


class Group_(BaseModel):
    name: str
    count: int


class Result(BaseModel):
    query: Query
    total: int
    rows: list[Row]
    """The newest ones."""
    groups: list[Group_]
    notes: list[str]


class BadQueryError(Exception):
    pass


def parse(text: str) -> Query:
    try:
        query = Query.model_validate_json(text)
    except ValidationError:
        raise BadQueryError("The model's answer is not a valid query. Try other words.") from None
    for moment in (query.since, query.until):
        _time(moment)
    if query.detection_class not in ("any", "", *CLASSES):
        raise BadQueryError("The model made up a detection class. Try other words.")
    return query


def _time(text: str) -> datetime | None:
    if not text:
        return None
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        raise BadQueryError("The model's answer has an invalid time. Try other words.") from None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _matching(db: DbSession, table: type[Agent | McpServer], name: str) -> dict[str, str]:
    rows = db.exec(
        select(table.id, table.name).where(col(table.name).icontains(name, autoescape=True))
    )
    return dict(rows.all())


def run(database: Engine, events: EventStore, query: Query) -> Result:
    notes: list[str] = []
    with DbSession(database) as db:
        agents = _matching(db, Agent, query.agent)
        servers = _matching(db, McpServer, query.server)
        for given, found, kind in (
            (query.agent, agents, "agent"),
            (query.server, servers, "server"),
        ):
            if given and not found:
                notes.append(f"No {kind} has “{given}” in its name.")
        if query.about == "detections":
            return _detections(db, query, agents, servers, notes)
    return _calls(events, query, agents, servers, notes)


def _calls(
    events: EventStore,
    query: Query,
    agents: dict[str, str],
    servers: dict[str, str],
    notes: list[str],
) -> Result:
    group = None
    if query.group_by == "severity" or query.group_by == "class":
        notes.append("Calls have no severity or class to group them by.")
    elif query.group_by != "none":
        group = query.group_by
    found = events.query_calls(
        limit=SHOWN,
        since=_time(query.since),
        until=_time(query.until),
        agent_ids=list(agents) if query.agent else None,
        server_ids=list(servers) if query.server else None,
        tool=query.tool,
        text=query.text,
        tag=query.tag,
        decision=None if query.decision == "any" else Decision(query.decision),
        group=group,
    )
    names = {"agent": agents, "server": servers}.get(group or "", {})
    return Result(
        query=query,
        total=found.total,
        rows=[
            Row(
                id=event.id,
                ts=event.ts,
                title=event.tool_name or event.method,
                agent=agents.get(event.agent_id, event.agent_id),
                server=servers.get(event.server_id, event.server_id),
                label=event.policy_decision.value,
            )
            for event in events.load(found.found)
        ],
        groups=[Group_(name=names.get(name, name), count=count) for name, count in found.groups],
        notes=notes,
    )


def _detections(
    db: DbSession,
    query: Query,
    agents: dict[str, str],
    servers: dict[str, str],
    notes: list[str],
) -> Result:
    tests: list[Any] = []
    if query.agent:
        tests.append(col(Detection.agent_id).in_(agents))
    if query.server:
        tests.append(col(Detection.server_id).in_(servers))
    if query.tool:
        tests.append(col(Detection.tool_name).icontains(query.tool, autoescape=True))
    if query.text:
        texts = (Detection.title, Detection.explanation, Detection.excerpt)
        tests.append(or_(*(col(text).icontains(query.text, autoescape=True) for text in texts)))
    if query.severities:
        tests.append(col(Detection.severity).in_(query.severities))
    if query.detection_class not in ("any", ""):
        tests.append(col(Detection.class_code) == query.detection_class)
    if query.status != "any":
        tests.append(col(Detection.status) == DetectionStatus(query.status))
    if since := _time(query.since):
        # One that happened again in the meantime counts as well.
        tests.append(col(Detection.updated_at) >= since)
    if until := _time(query.until):
        tests.append(col(Detection.ts) < until)
    for value, what in ((query.tag, "tags"), (query.decision.replace("any", ""), "decisions")):
        if value:
            notes.append(f"Detections have no {what}, so that part was left out.")
    total = db.exec(select(func.count()).select_from(Detection).where(*tests)).one()
    rows = db.exec(
        select(Detection).where(*tests).order_by(col(Detection.updated_at).desc()).limit(SHOWN)
    )
    columns: dict[str, Any] = {
        "agent": Detection.agent_id,
        "server": Detection.server_id,
        "tool": Detection.tool_name,
        "day": func.date(Detection.ts),
        "severity": Detection.severity,
        "class": Detection.class_code,
    }
    groups = []
    column = columns.get(query.group_by)
    if column is not None:
        order = column if query.group_by == "day" else func.count().desc()
        counted = db.exec(
            select(column, func.count()).where(*tests).group_by(column).order_by(order).limit(100)
        ).all()
        known = {"agent": agents, "server": servers}.get(query.group_by, {})
        groups = [
            Group_(name=known.get(name, str(name)) if name else "none", count=count)
            for name, count in counted
        ]
    elif query.group_by == "decision":
        notes.append("Detections have no decision to group them by.")
    return Result(
        query=query,
        total=total,
        rows=[
            Row(
                id=row.id,
                ts=row.updated_at,
                title=f"{row.class_code} {row.title}",
                agent=agents.get(row.agent_id or "", row.agent_id or ""),
                server=servers.get(row.server_id or "", row.server_id or ""),
                label=row.severity.value,
            )
            for row in rows
        ],
        groups=groups,
        notes=notes,
    )
