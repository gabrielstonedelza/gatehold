"""Compliance evidence reports (addendum 01, A13), as Markdown.

They list what Gatehold recorded for a period, grouped under the controls of a framework. Which
control each kind of evidence supports is in ``engine/mappings.yaml``, next to the detection
classes, so that one file can be updated without a code change. A report is evidence for an
assessor; it does not show compliance by itself. The console prints it as a PDF.
"""

from collections import Counter
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from importlib import resources
from typing import Any
from zoneinfo import ZoneInfo

import yaml
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold import __version__
from gatehold.codeguard.names import CodeDecision
from gatehold.control import ProfileMode, ReportType
from gatehold.engine.engine import CLASSES
from gatehold.events import Decision, PolicyMode, ServerStatus, Severity
from gatehold.governance import activity
from gatehold.governance.text import cell, table
from gatehold.store import audit
from gatehold.store.coverage import policies_everywhere
from gatehold.store.models import (
    Agent,
    AgentProfile,
    AgentRegister,
    ApprovalRequest,
    AuditLog,
    Case,
    CodeChange,
    CodeFinding,
    Detection,
    DetectionStatus,
    Grant,
    KillSwitch,
    McpServer,
    Override,
    Repo,
    ServerPin,
    Tool,
    UsageCap,
    User,
)
from gatehold.store.store import Store

TITLES = {
    ReportType.NIST_AI_RMF: "NIST AI RMF evidence",
    ReportType.ISO_42001: "ISO/IEC 42001 evidence",
    ReportType.OWASP_LLM: "OWASP Top 10 for LLM applications",
    ReportType.ATLAS_COVERAGE: "MITRE ATLAS coverage",
    ReportType.AGENT_REGISTER: "Agent register",
    ReportType.ACTIVITY: activity.TITLE,
}


def mappings() -> dict[str, Any]:
    text = resources.files("gatehold.engine").joinpath("mappings.yaml").read_text("utf-8")
    found: dict[str, Any] = yaml.safe_load(text)
    return found


def _day(moment: datetime | None) -> str:
    return moment.astimezone(UTC).date().isoformat() if moment else "-"


@dataclass(frozen=True)
class Period:
    start: date
    end: date
    """Included."""

    @property
    def since(self) -> datetime:
        return datetime(self.start.year, self.start.month, self.start.day, tzinfo=UTC)

    @property
    def until(self) -> datetime:
        return datetime(self.end.year, self.end.month, self.end.day, tzinfo=UTC) + timedelta(days=1)

    def within(self, zone: ZoneInfo) -> tuple[datetime, datetime]:
        """The same days where that is the time zone."""
        ends = (self.start, self.end + timedelta(days=1))
        first, last = (datetime(d.year, d.month, d.day, tzinfo=zone) for d in ends)
        return first, last

    def __str__(self) -> str:
        return f"{self.start.isoformat()}..{self.end.isoformat()}"

    def covers(self, moment: datetime | None) -> bool:
        return moment is not None and self.since <= moment < self.until


class Evidence:
    """What was recorded, read once for a report."""

    def __init__(self, store: Store, period: Period) -> None:
        self.period = period
        with DbSession(store.database) as db:
            self.agents = list(db.exec(select(Agent).order_by(Agent.name)))
            self.servers = list(db.exec(select(McpServer)))
            self.tools = list(db.exec(select(Tool)))
            self.pins = list(db.exec(select(ServerPin)))
            self.profiles = {p.agent_id: p for p in db.exec(select(AgentProfile))}
            self.registers = {r.agent_id: r for r in db.exec(select(AgentRegister))}
            self.users = {u.id: u.email for u in db.exec(select(User))}
            self.approvals = [
                a
                for a in db.exec(select(ApprovalRequest).where(ApprovalRequest.ts >= period.since))
                if period.covers(a.ts)
            ]
            self.overrides = [o for o in db.exec(select(Override)) if period.covers(o.ts)]
            self.references = {
                o.id: change.reference
                for o in self.overrides
                if (change := db.get(CodeChange, o.change_id)) is not None
            }
            self.changes = [
                c
                for c in db.exec(
                    select(CodeChange).where(
                        CodeChange.ts >= period.since, CodeChange.ts < period.until
                    )
                )
                if c.agent_id and c.kind != "command"
            ]
            self.repos = {r.id: r.name for r in db.exec(select(Repo))}
            self.serious = set(
                db.exec(
                    select(CodeFinding.change_id).where(
                        col(CodeFinding.severity).in_([Severity.CRITICAL, Severity.HIGH])
                    )
                )
            )
            self.grants = [g for g in db.exec(select(Grant)) if period.covers(g.starts_at)]
            self.switches = [s for s in db.exec(select(KillSwitch)) if period.covers(s.engaged_at)]
            self.engaged = [s for s in db.exec(select(KillSwitch)) if s.released_at is None]
            self.caps = [c for c in db.exec(select(UsageCap)) if c.enabled]
            self.detections = [
                d
                for d in db.exec(select(Detection).where(Detection.ts >= period.since))
                if period.covers(d.ts)
            ]
            self.cases = [c for c in db.exec(select(Case)) if period.covers(c.created_at)]
            self.audit_entries = sum(
                period.covers(entry.ts)
                for entry in db.exec(select(AuditLog).where(col(AuditLog.ts) >= period.since))
            )
            self.audit = audit.verify(db)
        self.policies = store.policies.all()
        self.everywhere = policies_everywhere(store)
        self.connected = store.coverage.agents()
        self.simulation = store.simulations.latest()
        hours = int((period.until - period.since).total_seconds() // 3600)
        self.calls: Counter[Decision] = Counter()
        for (_, decision, hour), number in store.events.count_calls(period.since).items():
            if hour < hours:
                self.calls[decision] += number

    # --- Each kind of evidence, as lines of Markdown

    def lines(self, kind: str) -> list[str]:
        found: list[str] = getattr(self, f"_{kind}")()
        return found

    def _inventory(self) -> list[str]:
        statuses = Counter(s.status for s in self.servers)
        approved = sum(t.approved_hash == t.desc_hash for t in self.tools)
        return [
            f"{len(self.agents)} agents and {len(self.servers)} MCP servers are in the inventory: "
            f"{statuses[ServerStatus.APPROVED]} approved, {statuses[ServerStatus.BLOCKED]} "
            f"blocked, {statuses[ServerStatus.UNAPPROVED]} not yet reviewed.",
            f"{len(self.tools)} tools, {approved} approved as they are now.",
            f"{len(self.pins)} server pins, {sum(p.enforced for p in self.pins)} enforced.",
            "The inventory is exported as an AI-BOM with `gatehold export aibom` (CycloneDX 1.6).",
        ]

    def _register(self) -> list[str]:
        registers = [self.registers.get(a.id) for a in self.agents]
        owned = sum(bool(r and r.owner_user_id) for r in registers)
        rated = sum(bool(r and r.risk_level) for r in registers)
        purpose = sum(bool(r and r.purpose) for r in registers)
        today = datetime.now(UTC)
        overdue = sum(bool(r and r.review_due_at and r.review_due_at < today) for r in registers)
        return [
            f"{owned} of {len(self.agents)} agents have an owner, {rated} a risk level, and "
            f"{purpose} a stated purpose.",
            f"{overdue} reviews are overdue.",
        ]

    def _profiles(self) -> list[str]:
        modes = Counter(p.mode for p in self.profiles.values())
        return [
            f"Agent profiles: {modes[ProfileMode.ENFORCE]} enforced, "
            f"{modes[ProfileMode.MONITOR]} in monitor mode, {modes[ProfileMode.LEARNING]} "
            "learning. An enforced profile refuses every call that it does not allow."
        ]

    def _policies(self) -> list[str]:
        enabled = [p for p in self.policies if p.enabled]
        enforced = sum(p.mode is PolicyMode.ENFORCE for p in enabled)
        found = [f"{len(enabled)} policies are enabled, {enforced} of them enforced."]
        if self.everywhere is False:
            gaps = [f"{one.name} on {one.host}" for one in self.connected if not one.covered]
            found.append(
                "Those that depend on what was read before are not in force everywhere yet. They "
                "do not see everything that these do: "
                f"{', '.join(dict.fromkeys(gaps)) or 'agents with an older Gatehold'}."
            )
        elif self.everywhere:
            found.append(
                "Those that depend on what was read before see everything that was connected when "
                "this report was made."
                if self.connected
                else "Nothing was connected when this report was made, so it cannot say what those "
                "see that depend on what was read before."
            )
        return found

    def _approvals(self) -> list[str]:
        states = Counter(a.state.value for a in self.approvals)
        said = ", ".join(f"{n} {state}" for state, n in sorted(states.items())) or "none"
        lines = [f"Calls and code changes held for a person to approve in this period: {said}."]
        if self.overrides:
            made = "; ".join(
                f"{self.references.get(one.id, 'a change')} by {cell(one.actor)} "
                f"({one.scope.value}): {cell(one.reason)}"
                for one in sorted(self.overrides, key=lambda one: one.ts)[:50]
            )
            lines.append(
                "Blocks of Code Guard that a person overrode in this period: "
                f"{len(self.overrides)}. {made}."
            )
        return lines

    def _code(self) -> list[str]:
        if not self.changes:
            return []
        decisions = Counter(c.decision for c in self.changes)
        stopped = decisions[CodeDecision.BLOCKED] + decisions[CodeDecision.WAITING]
        return [
            f"AI-assisted change records: {len(self.changes)} changes to code by AI agents were "
            f"checked in this period, {stopped} of them stopped, "
            f"{decisions[CodeDecision.APPROVED] + decisions[CodeDecision.OVERRIDDEN]} allowed by a "
            "person. Who changed what is listed at the end of this report."
        ]

    def _grants(self) -> list[str]:
        return [
            f"Temporary access granted in this period: {len(self.grants)}, "
            f"{sum(g.revoked_at is not None for g in self.grants)} revoked early. Each has a "
            "reason and an expiry."
        ]

    def _switches(self) -> list[str]:
        return [
            f"Kill switches engaged in this period: {len(self.switches)}. Engaged now: "
            f"{len(self.engaged)}."
        ]

    def _caps(self) -> list[str]:
        return [f"{len(self.caps)} usage caps are enabled."]

    def _detections(self) -> list[str]:
        if not self.detections:
            return ["No detections in this period."]
        severities = Counter(d.severity.value for d in self.detections)
        classes = Counter(d.class_code for d in self.detections)
        still = sum(d.status is DetectionStatus.OPEN for d in self.detections)
        return [
            f"{len(self.detections)} detections: "
            + ", ".join(f"{n} {s}" for s, n in sorted(severities.items()))
            + f". {still} are still open.",
            "By class: "
            + ", ".join(
                f"{code} {CLASSES[code].name if code in CLASSES else ''} ({n})"
                for code, n in sorted(classes.items())
            )
            + ".",
        ]

    def _blocks(self) -> list[str]:
        total = sum(self.calls.values())
        return [
            f"{total} tool calls were recorded: {self.calls[Decision.BLOCK]} blocked, "
            f"{self.calls[Decision.ALERT]} allowed with an alert."
        ]

    def _cases(self) -> list[str]:
        statuses = Counter(c.status.value for c in self.cases)
        said = ", ".join(f"{n} {s}" for s, n in sorted(statuses.items())) or "none"
        return [f"Cases opened in this period: {said}."]

    def _simulation(self) -> list[str]:
        run = self.simulation
        if run is None:
            return ["No attack simulation was run. Run `gatehold simulate`."]
        r = run.results
        who = f"as {run.agent}" if run.agent else "with policies only"
        return [
            f"Latest attack simulation, {_day(run.ts)}, {who}: {r.get('blocked')} of "
            f"{r.get('total')} scenarios blocked ({r.get('coverage')}%), {r.get('detected')} "
            "detected."
        ]

    def _audit(self) -> list[str]:
        intact = (
            "intact" if self.audit.broken_at is None else f"BROKEN at entry {self.audit.broken_at}"
        )
        return [
            f"{self.audit_entries} audit log entries in this period. The hash chain of all "
            f"{self.audit.entries} entries is {intact}."
        ]


def _framework(evidence: Evidence, key: str) -> list[str]:
    framework = mappings()["frameworks"][key]
    lines = [f"Framework: {framework['name']}, {framework['version']}.", ""]
    group = None
    for control in framework["controls"]:
        if control["group"] != group:
            group = control["group"]
            lines += [f"## {group}", ""]
        lines += [f"### {control['id']}: {control['title']}", ""]
        lines += [f"- {line}" for kind in control["evidence"] for line in evidence.lines(kind)]
        lines.append("")
    return lines


CONTROLS = ("profiles", "policies", "caps")


def _change_records(evidence: Evidence) -> list[str]:
    """What agents changed, by repository and agent (addendum 02, section 7)."""
    if not evidence.changes:
        return []
    agents = {agent.id: agent.name for agent in evidence.agents}
    groups: dict[tuple[str, str], list[CodeChange]] = {}
    for change in evidence.changes:
        key = (evidence.repos.get(change.repo_id, "-"), agents.get(change.agent_id or "", "-"))
        groups.setdefault(key, []).append(change)
    rows: list[list[object]] = []
    for (repo, agent), changes in sorted(groups.items()):
        decisions = Counter(change.decision for change in changes)
        rows.append(
            [
                repo,
                agent,
                len(changes),
                len({change.commit_sha for change in changes if change.commit_sha}),
                decisions[CodeDecision.BLOCKED] + decisions[CodeDecision.WAITING],
                decisions[CodeDecision.APPROVED],
                decisions[CodeDecision.OVERRIDDEN],
                sum(change.id in evidence.serious for change in changes),
            ]
        )
    return [
        "## AI-assisted change records",
        "",
        "Changes to code that AI agents made or tried to make, as Code Guard recorded them. "
        "`gatehold export code` writes out each one, with its findings and who approved it.",
        "",
        *table(
            [
                "Repository", "Agent", "Changes", "Commits", "Stopped", "Approved", "Overridden",
                "With serious findings",
            ],
            rows,
        ),
    ]  # fmt: skip


def _owasp(evidence: Evidence) -> list[str]:
    titles = mappings()["owasp_llm"]
    scenarios = evidence.simulation.results.get("scenarios", []) if evidence.simulation else []
    lines = [
        "Controls in place for every risk:",
        "",
        *(
            f"- {line}"
            for kind in ("profiles", "policies", "caps")
            for line in evidence.lines(kind)
        ),
        "",
    ]
    for risk, title in titles.items():
        classes = [code for code, info in CLASSES.items() if risk in info.owasp]
        found = [d for d in evidence.detections if d.class_code in classes]
        tried = [s for s in scenarios if set(s["classes"]) & set(classes)]
        lines += [f"## {risk} {title}", ""]
        lines.append(f"- Detected by: {', '.join(f'{c} {CLASSES[c].name}' for c in classes)}.")
        lines.append(f"- Detections in this period: {len(found)}.")
        if tried:
            blocked = sum(s["blocked"] for s in tried)
            lines.append(
                f"- Latest simulation: {blocked} of {len(tried)} scenarios of these classes "
                "blocked."
            )
        lines.append("")
    return lines


def _atlas(evidence: Evidence) -> list[str]:
    known = sorted({t for info in CLASSES.values() for t in info.atlas})
    measured: dict[str, dict[str, int]] = (
        evidence.simulation.results.get("atlas", {}) if evidence.simulation else {}
    )
    seen = Counter(t for d in evidence.detections for t in d.atlas_ids)
    lines = [*(f"- {line}" for line in evidence.lines("simulation")), ""]
    rows: list[list[object]] = []
    for technique in known:
        counts = measured.get(technique)
        if not counts:
            status = "not covered by a simulation"
        elif counts["blocked"] == counts["scenarios"]:
            status = "blocked"
        elif counts["detected"] == counts["scenarios"]:
            status = "detected, not always blocked"
        else:
            status = "partly detected"
        rows.append(
            [
                technique,
                counts["scenarios"] if counts else 0,
                counts["detected"] if counts else 0,
                counts["blocked"] if counts else 0,
                seen[technique],
                status,
            ]
        )
    lines += table(
        ["Technique", "Scenarios", "Detected", "Blocked", "Detections in period", "Status"], rows
    )
    return lines


def _register(evidence: Evidence) -> list[str]:
    rows: list[list[object]] = []
    for agent in evidence.agents:
        r = evidence.registers.get(agent.id)
        profile = evidence.profiles.get(agent.id)
        rows.append(
            [
                agent.name,
                evidence.users.get(r.owner_user_id, "") if r and r.owner_user_id else "No owner",
                r.risk_level.value if r and r.risk_level else "-",
                r.purpose if r else "",
                profile.mode.value if profile else "-",
                _day(r.last_reviewed_at) if r else "-",
                _day(r.review_due_at) if r else "-",
                _day(agent.last_seen),
            ]
        )
    return [
        *(f"- {line}" for line in evidence.lines("register")),
        "",
        *table(
            ["Agent", "Owner", "Risk", "Purpose", "Profile", "Reviewed", "Review due", "Last seen"],
            rows,
        ),
    ]


def generate(store: Store, report_type: ReportType, period: Period) -> str:
    if report_type is ReportType.ACTIVITY:
        zone = store.options.daily_report.zone
        return activity.report(store, *period.within(zone), zone)
    evidence = Evidence(store, period)
    body = {
        ReportType.NIST_AI_RMF: lambda: _framework(evidence, "nist_ai_rmf"),
        ReportType.ISO_42001: lambda: _framework(evidence, "iso_42001"),
        ReportType.OWASP_LLM: lambda: _owasp(evidence),
        ReportType.ATLAS_COVERAGE: lambda: _atlas(evidence),
        ReportType.AGENT_REGISTER: lambda: _register(evidence),
    }[report_type]()
    if report_type in (ReportType.NIST_AI_RMF, ReportType.ISO_42001, ReportType.OWASP_LLM):
        body += _change_records(evidence)
    head = [
        f"# {TITLES[report_type]}",
        "",
        f"Period: {period.start.isoformat()} to {period.end.isoformat()} (UTC). Generated by "
        f"Gatehold {__version__} on {datetime.now(UTC).isoformat(timespec='minutes')}.",
        "",
        "This report lists what Gatehold recorded. It is evidence for an assessment, and does not "
        "show compliance by itself.",
        "",
    ]
    return "\n".join(head + body).rstrip() + "\n"
