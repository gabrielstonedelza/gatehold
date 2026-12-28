"""What agents did in a period, as Markdown.

Names of agents, servers and tools come from outside, so they are cut short and kept on one line.
Arguments and results of calls are left out: they stay with the calls themselves.
"""

from collections import Counter
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold import __version__
from gatehold.codeguard.names import CodeDecision
from gatehold.events import Decision, Severity
from gatehold.governance.text import table
from gatehold.store.events import Tally
from gatehold.store.models import (
    Agent,
    ApprovalRequest,
    CodeChange,
    Detection,
    DetectionStatus,
    KillSwitch,
    McpServer,
    Repo,
    Session,
    now,
)
from gatehold.store.store import Store

TITLE = "What agents did"
MOST = 50
"""Rows of a table. The rest is counted."""


def _count(number: int, one: str, many: str | None = None) -> str:
    return f"{number} {one if number == 1 else many or one + 's'}"


def _why(tally: Tally) -> str:
    """What stopped a call, as far as its record says."""
    if tally.approval:
        return "No person approved it"
    if tally.policy:
        return f"The policy {tally.policy}"
    if tally.cap:
        return "A usage cap"
    if tally.profile == "deny":
        return "The agent's profile"
    if tally.tool_unapproved and tally.profile is None:
        return "The tool is not approved"
    return "A kill switch or a blocked server"


def _more(rows: list[Any]) -> list[str]:
    left = len(rows) - MOST
    return [f"And {left} more, which the console shows.", ""] if left > 0 else []


def report(store: Store, since: datetime, until: datetime, zone: ZoneInfo) -> str:
    """``until`` is not included."""

    def at(moment: datetime) -> str:
        return moment.astimezone(zone).strftime("%d %b %H:%M")

    tallies = store.events.tally(since, until)
    with DbSession(store.database) as db:
        agents = dict(db.exec(select(Agent.id, Agent.name)).all())
        servers = dict(db.exec(select(McpServer.id, McpServer.name)).all())
        repos = dict(db.exec(select(Repo.id, Repo.name)).all())
        folders = dict(
            db.exec(
                select(Session.id, Session.workspace).where(
                    col(Session.id).in_({t.session_id for t in tallies})
                )
            ).all()
        )
        detections = list(
            db.exec(
                select(Detection)
                .where(Detection.ts >= since, Detection.ts < until)
                .order_by(col(Detection.ts).desc())
            )
        )
        still_open = db.exec(
            select(Detection.severity).where(Detection.status == DetectionStatus.OPEN)
        ).all()
        approvals = Counter(
            a.state.value
            for a in db.exec(
                select(ApprovalRequest).where(
                    ApprovalRequest.ts >= since, ApprovalRequest.ts < until
                )
            )
        )
        changes = [
            c
            for c in db.exec(
                select(CodeChange).where(CodeChange.ts >= since, CodeChange.ts < until)
            )
            if c.agent_id and c.kind != "command"
        ]
        switches = [s for s in db.exec(select(KillSwitch)) if since <= s.engaged_at < until]

    calls = sum(t.calls for t in tallies)
    blocked = sum(t.calls for t in tallies if t.decision is Decision.BLOCK)
    alerts = sum(t.calls for t in tallies if t.decision is Decision.ALERT)
    stopped = sum(c.decision in (CodeDecision.BLOCKED, CodeDecision.WAITING) for c in changes)
    active = {t.agent_id for t in tallies} | {c.agent_id for c in changes if c.agent_id}
    severities = Counter(d.severity for d in detections)
    by_severity = ", ".join(f"{severities[s]} {s.value}" for s in Severity if severities[s])
    serious = sum(s in (Severity.CRITICAL, Severity.HIGH) for s in still_open)

    if active:
        said = [
            f"{_count(len(active), 'agent')} made {_count(calls, 'tool call')}: "
            f"{blocked} blocked, {alerts} allowed with an alert."
        ]
    else:
        said = ["No agent did anything that Gatehold saw."]
    if changes:
        said.append(f"{_count(len(changes), 'change')} to code, {stopped} of them stopped.")
    said.append(
        f"{_count(len(detections), 'new detection')}: {by_severity}."
        if detections
        else "No new detections."
    )
    said.append(
        f"{_count(serious, 'critical or high detection')} {'is' if serious == 1 else 'are'} "
        f"open now, of {len(still_open)} open ones."
        if serious
        else "No critical or high detection is open now."
    )
    if approvals:
        held = ", ".join(f"{n} {state}" for state, n in sorted(approvals.items()))
        said.append(f"Held for a person to approve: {held}.")
    if switches:
        said.append(f"Kill switches used: {len(switches)}.")

    # --- By agent and the folder it worked in

    lines = ["## In short", "", *(f"- {line}" for line in said), "", "## Agents", ""]
    groups: dict[tuple[str, str], list[Tally]] = {}
    for tally in tallies:
        folder = folders.get(tally.session_id) or ""
        groups.setdefault((tally.agent_id, folder), []).append(tally)
    rows: list[list[object]] = []
    for (agent_id, folder), group in sorted(
        groups.items(), key=lambda item: -sum(t.calls for t in item[1])
    ):
        tools: Counter[str] = Counter()
        for tally in group:
            tools[tally.tool_name or "-"] += tally.calls
        rows.append(
            [
                agents.get(agent_id, agent_id),
                folder,
                sum(t.calls for t in group),
                sum(t.calls for t in group if t.decision is Decision.BLOCK),
                sum(t.calls for t in group if t.decision is Decision.ALERT),
                ", ".join(sorted({servers.get(t.server_id, "-") for t in group})),
                ", ".join(f"{tool} ({n})" for tool, n in tools.most_common(5)),
                at(max(t.last for t in group)),
            ]
        )
    lines += table(
        ["Agent", "Folder", "Calls", "Blocked", "Alerts", "Servers", "Most used tools", "Last"],
        rows[:MOST],
    ) + _more(rows)

    # --- What was blocked, the same thing in one row

    lines += ["## Blocked calls", ""]
    refused: dict[tuple[str, str, str, str], tuple[int, datetime]] = {}
    for tally in tallies:
        if tally.decision is not Decision.BLOCK:
            continue
        key = (tally.agent_id, tally.server_id, tally.tool_name or "-", _why(tally))
        number, last = refused.get(key, (0, tally.last))
        refused[key] = (number + tally.calls, max(last, tally.last))
    rows = [
        [at(last), agents.get(agent, agent), servers.get(server, "-"), tool, number, why]
        for (agent, server, tool, why), (number, last) in sorted(
            refused.items(), key=lambda item: item[1][1], reverse=True
        )
    ]
    lines += table(["Last", "Agent", "Server", "Tool", "Times", "Stopped by"], rows[:MOST])
    lines += _more(rows)

    lines += ["## New detections", ""]
    order = list(Severity)
    detections.sort(key=lambda d: order.index(d.severity))
    rows = [
        [
            d.severity.value,
            d.class_code,
            d.title,
            agents.get(d.agent_id or "", "-"),
            d.status.value.replace("_", " "),
            at(d.ts),
        ]
        for d in detections
    ]
    lines += table(["Severity", "Class", "What", "Agent", "Status", "First seen"], rows[:MOST])
    lines += _more(rows)

    if changes:
        lines += ["## Changes to code", ""]
        by_repo: dict[tuple[str, str], list[CodeChange]] = {}
        for change in changes:
            by_repo.setdefault((change.repo_id, change.agent_id or ""), []).append(change)
        rows = [
            [
                repos.get(repo, "-"),
                agents.get(agent, "-"),
                len(group),
                len({c.file_path for c in group}),
                sum(c.decision in (CodeDecision.BLOCKED, CodeDecision.WAITING) for c in group),
                sum(c.decision in (CodeDecision.APPROVED, CodeDecision.OVERRIDDEN) for c in group),
            ]
            for (repo, agent), group in sorted(by_repo.items(), key=lambda item: -len(item[1]))
        ]
        head = ["Repository", "Agent", "Changes", "Files", "Stopped", "Allowed by a person"]
        lines += table(head, rows[:MOST]) + _more(rows)
    if switches:
        lines += ["## Kill switches", ""]
        rows = [[at(s.engaged_at), s.scope.value, s.engaged_by, s.reason] for s in switches]
        lines += table(["When", "Stopped", "By", "Why"], rows[:MOST]) + _more(rows)

    head_lines = [
        f"# {TITLE}",
        "",
        f"From {at(since)} to {at(until)} ({zone.key}). Generated by Gatehold {__version__} on "
        f"{now().astimezone(zone).isoformat(timespec='minutes')}.",
        "",
        "Only what went through Gatehold is counted, and only for as long as it is kept.",
        "",
    ]
    return "\n".join(head_lines + lines).rstrip() + "\n"
