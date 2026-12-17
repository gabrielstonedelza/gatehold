"""The AI inventory as a bill of materials (addendum 01, A9): CycloneDX 1.6 JSON, and CSV.

Agents are application components. The MCP servers they use are services, with their tools as nested
services. A server pinned to a package version also gets a library component with a package URL.
MCP clients do not say which model they run, so models are only listed when a client named one.
Server commands and addresses are stored redacted, so no secret reaches the export.
"""

import csv
import io
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold import __version__
from gatehold.control import PinType
from gatehold.events import Transport
from gatehold.store.models import (
    Agent,
    AgentProfile,
    AgentRegister,
    McpServer,
    ProfileRule,
    ServerPin,
    Session,
    Tool,
    User,
)

SCHEMA = "http://cyclonedx.org/schema/bom-1.6.schema.json"
CSV_COLUMNS = [
    "kind",
    "id",
    "name",
    "server",
    "transport",
    "status",
    "client_type",
    "host",
    "owner",
    "risk_level",
    "profile_mode",
    "profile_rules",
    "pins",
    "approved",
    "first_seen",
    "last_seen",
]


def _properties(**given: object) -> list[dict[str, str]]:
    return [
        {"name": f"gatehold:{name}", "value": str(value)}
        for name, value in given.items()
        if value is not None and value != ""
    ]


def _time(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _purl(pin_value: str) -> str | None:
    """``name@version`` from a version pin. npm scopes keep their ``@``."""
    name, _, version = pin_value.rpartition("@")
    if not name or not version:
        return None
    if name.startswith("@"):
        return f"pkg:npm/{name.replace('@', '%40', 1)}@{version}"
    return f"pkg:generic/{name}@{version}"


def build(db: DbSession, moment: datetime | None = None) -> dict[str, Any]:
    """Everything known about agents, servers, tools, pins and profiles."""
    moment = moment or datetime.now(UTC)
    agents = list(db.exec(select(Agent).order_by(Agent.name, Agent.id)))
    servers = list(db.exec(select(McpServer).order_by(McpServer.name, McpServer.id)))
    tools: dict[str, list[Tool]] = {}
    for tool in db.exec(select(Tool).order_by(Tool.name)):
        tools.setdefault(tool.server_id, []).append(tool)
    pins: dict[str, list[ServerPin]] = {}
    for pin in db.exec(select(ServerPin).order_by(col(ServerPin.created_at))):
        pins.setdefault(pin.server_id, []).append(pin)
    profiles = {p.agent_id: p for p in db.exec(select(AgentProfile))}
    rules: dict[str, int] = {}
    for rule in db.exec(select(ProfileRule)):
        rules[rule.profile_id] = rules.get(rule.profile_id, 0) + 1
    registers = {r.agent_id: r for r in db.exec(select(AgentRegister))}
    owners = {user.id: user.email for user in db.exec(select(User))}
    used: dict[str, set[str]] = {}
    for agent_id, server_id in db.exec(select(Session.agent_id, Session.server_id).distinct()):
        used.setdefault(agent_id, set()).add(server_id)

    components: list[dict[str, Any]] = []
    for agent in agents:
        profile = profiles.get(agent.id)
        register = registers.get(agent.id)
        owner = owners.get(register.owner_user_id) if register and register.owner_user_id else None
        components.append(
            {
                "type": "application",
                "bom-ref": f"agent:{agent.id}",
                "name": agent.name,
                "description": (register.purpose if register else "") or "An AI agent",
                "properties": _properties(
                    kind="agent",
                    id=agent.id,
                    client_type=agent.client_type.value,
                    host=agent.host,
                    owner=owner,
                    risk_level=register.risk_level.value
                    if register and register.risk_level
                    else None,
                    data_categories=", ".join(register.data_categories) if register else None,
                    profile_mode=profile.mode.value if profile else None,
                    profile_rules=rules.get(profile.id, 0) if profile else None,
                    profile_template=profile.template_id if profile else None,
                    first_seen=_time(agent.first_seen),
                    last_seen=_time(agent.last_seen),
                ),
            }
        )

    services: list[dict[str, Any]] = []
    for server in servers:
        service: dict[str, Any] = {
            "bom-ref": f"server:{server.id}",
            "name": server.name,
            "description": "An MCP server",
            "properties": _properties(
                kind="mcp_server",
                id=server.id,
                transport=server.transport.value,
                status=server.status.value,
                command=server.command_or_url if server.transport is Transport.STDIO else None,
                first_seen=_time(server.first_seen),
                last_seen=_time(server.last_seen),
            )
            + [
                prop
                for pin in pins.get(server.id, [])
                for prop in _properties(
                    **{
                        f"pin.{pin.pin_type.value}": pin.pin_value,
                        f"pin.{pin.pin_type.value}.enforced": str(pin.enforced).lower(),
                    }
                )
            ],
        }
        if server.transport is not Transport.STDIO:
            service["endpoints"] = [server.command_or_url]
        if found := tools.get(server.id):
            service["services"] = [
                {
                    "bom-ref": f"tool:{tool.id}",
                    "name": tool.name,
                    **({"description": tool.description[:1000]} if tool.description else {}),
                    "properties": _properties(
                        kind="mcp_tool",
                        id=tool.id,
                        approved=str(tool.approved_hash == tool.desc_hash).lower(),
                        description_sha256=tool.desc_hash,
                        version=tool.version,
                    ),
                }
                for tool in found
            ]
        services.append(service)
        for pin in pins.get(server.id, []):
            if pin.pin_type is PinType.VERSION and (purl := _purl(pin.pin_value)):
                name, _, version = pin.pin_value.rpartition("@")
                components.append(
                    {
                        "type": "library",
                        "bom-ref": f"pin:{pin.id}",
                        "name": name,
                        "version": version,
                        "purl": purl,
                        "properties": _properties(kind="mcp_server_package", server=server.id),
                    }
                )

    known = {f"server:{server.id}" for server in servers}
    dependencies = [
        {
            "ref": f"agent:{agent.id}",
            "dependsOn": sorted(
                ref for ref in (f"server:{s}" for s in used.get(agent.id, ())) if ref in known
            ),
        }
        for agent in agents
    ]
    dependencies += [
        {"ref": f"server:{pin.server_id}", "dependsOn": [f"pin:{pin.id}"]}
        for found in pins.values()
        for pin in found
        if pin.pin_type is PinType.VERSION and _purl(pin.pin_value)
    ]
    return {
        "$schema": SCHEMA,
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": _time(moment),
            "tools": {
                "components": [{"type": "application", "name": "Gatehold", "version": __version__}]
            },
            "component": {
                "type": "application",
                "bom-ref": "gatehold-inventory",
                "name": "AI agents and MCP servers seen by Gatehold",
            },
        },
        "components": components,
        "services": services,
        "dependencies": dependencies,
    }


def _cell(value: str) -> str:
    """Spreadsheets run a cell that starts like a formula, so such a cell starts with a quote."""
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def to_csv(bom: dict[str, Any]) -> str:
    """One row per agent, server and tool."""
    out = io.StringIO()
    writer = csv.DictWriter(out, CSV_COLUMNS, extrasaction="ignore", lineterminator="\r\n")
    writer.writeheader()

    def row(**given: str) -> None:
        writer.writerow({name: _cell(value) for name, value in given.items()})

    def props(item: dict[str, Any]) -> dict[str, str]:
        return {p["name"].removeprefix("gatehold:"): p["value"] for p in item.get("properties", [])}

    for component in bom["components"]:
        found = props(component)
        if found.get("kind") == "agent":
            row(**{**found, "kind": "agent", "name": component["name"]})
    for service in bom["services"]:
        found = props(service)
        pinned = "; ".join(
            f"{name.removeprefix('pin.')}={value}"
            for name, value in found.items()
            if name.startswith("pin.") and not name.endswith(".enforced")
        )
        row(**{**found, "kind": "mcp_server", "name": service["name"], "pins": pinned})
        for tool in service.get("services", []):
            row(
                **{
                    **props(tool),
                    "kind": "mcp_tool",
                    "name": tool["name"],
                    "server": service["name"],
                }
            )
    return out.getvalue()
