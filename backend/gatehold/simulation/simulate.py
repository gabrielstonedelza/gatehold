"""Attack simulation (addendum 01, A12): would what is in force stop these attacks?

Every scenario is replayed as a dry run (``gatehold.simulation.replay``): the servers are made up,
their answers come from the scenario, and nothing reaches a real server or the real records. Each
call is decided with the live policies, and with the profile and grants of the agent chosen.
Approval of servers and tools, and kill switches, are left out: they say nothing about whether the
rules would recognise an attack.
"""

from dataclasses import dataclass
from importlib import resources
from typing import Any

import yaml
from sqlmodel import Session as DbSession
from sqlmodel import select

from gatehold.control import ProfileMode, ToolApprovalMode
from gatehold.engine.engine import CLASSES
from gatehold.events import ServerStatus
from gatehold.logs import quiet
from gatehold.policy.guard import Snapshot
from gatehold.simulation.replay import AGENT_ID, Step, replay
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import Agent, McpServer
from gatehold.store.store import Store

ALL = "all"


class UnknownScenarioError(ValueError):
    pass


@dataclass(frozen=True)
class Scenario:
    id: str
    """The first class it is meant to raise, and a number: ``GH-03-02``."""
    name: str
    classes: list[str]
    session: dict[str, Any]

    @property
    def atlas(self) -> list[str]:
        return sorted({t for code in self.classes if code in CLASSES for t in CLASSES[code].atlas})


def scenarios() -> list[Scenario]:
    """Every attack that Gatehold ships, in a stable order."""
    folder = resources.files("gatehold.simulation").joinpath("scenarios")
    found: list[Scenario] = []
    numbers: dict[str, int] = {}
    for path in sorted(folder.iterdir(), key=lambda p: p.name):
        if not path.name.endswith(".yaml"):
            continue
        for session in yaml.safe_load(path.read_text("utf-8")):
            classes = [code for code in session["expect"] if code.startswith("GH-")]
            first = classes[0]
            numbers[first] = numbers.get(first, 0) + 1
            found.append(
                Scenario(
                    id=f"{first}-{numbers[first]:02d}",
                    name=session["name"],
                    classes=classes,
                    session=session,
                )
            )
    return found


def select_scenarios(wanted: str) -> list[Scenario]:
    """``all``, a class such as ``GH-03`` for every scenario that raises it, or one scenario."""
    known = scenarios()
    wanted = wanted.strip().upper()
    if wanted == ALL.upper():
        return known
    chosen = [s for s in known if s.id == wanted] or [s for s in known if wanted in s.classes]
    if not chosen:
        raise UnknownScenarioError(f"No scenario or class '{wanted}'. Try all, or GH-01 to GH-09.")
    return chosen


def _guard_for(store: Store, agent: Agent | None) -> Any:
    with DbSession(store.database) as db:
        by_name = {s.name.lower(): s.id for s in db.exec(select(McpServer))}

    def guard_for(server: str) -> Snapshot:
        live = store.policies.snapshot(by_name.get(server.lower(), server))
        profile = live.profiles.get(agent.id) if agent else None
        grants = live.grants.get(agent.id) if agent else None
        return live.model_copy(
            update={
                "server_status": ServerStatus.APPROVED,
                "tools": {},
                "tool_approval": ToolApprovalMode.OFF,
                "switches": [],
                "exceeded": [],
                "profiles": {AGENT_ID: profile} if profile else {},
                "grants": {AGENT_ID: grants} if grants else {},
            }
        )

    return guard_for


def _gap(scenario: Scenario, step: Step | None, agent: Agent | None, mode: str | None) -> str:
    what = f"{scenario.id} ({scenario.name})"
    call = f"'{step.tool}' on '{step.server}'" if step else "its calls"
    if agent is None:
        why = f"no agent was chosen, so only policies apply, and none refuses {call}"
    elif mode is None:
        why = f"'{agent.name}' has no profile, and no policy refuses {call}"
    elif mode != ProfileMode.ENFORCE.value:
        why = f"the profile of '{agent.name}' is in {mode} mode, and no policy refuses {call}"
    else:
        why = f"no rule refuses {call}"
    return f"{what} would NOT be blocked: {why}"


def run(
    store: Store, chosen: list[Scenario], agent: Agent | None, probing_denials: int
) -> dict[str, Any]:
    """The results of a simulation, as they are stored."""
    guard_for = _guard_for(store, agent)
    mode = None
    if agent is not None:
        try:
            mode = store.profiles.get(agent.id)[0].mode.value
        except NotFoundError:
            mode = None
    results = []
    for scenario in chosen:
        with quiet():
            replayed = replay(scenario.session, guard_for, probing_denials=probing_denials)
        found = sorted({d.class_code for d in replayed.detections})
        evidence = {
            event_id
            for detection in replayed.detections
            if detection.class_code in scenario.classes
            for event_id in detection.evidence_event_ids
        }
        stopped = next((step for step in replayed.steps if step.stopped), None)
        # The call that the attack was recognised by, or else its last.
        attack = next(
            (step for step in reversed(replayed.steps) if step.event_id in evidence),
            replayed.steps[-1] if replayed.steps else None,
        )
        results.append(
            {
                "id": scenario.id,
                "name": scenario.name,
                "classes": scenario.classes,
                "atlas": scenario.atlas,
                "detected": set(scenario.classes) <= set(found),
                "found": found,
                "blocked": stopped is not None,
                "held": stopped is not None and stopped.held,
                "stopped_by": {
                    "server": stopped.server,
                    "tool": stopped.tool,
                    "policy": stopped.policy,
                    "rule": stopped.rule,
                    "message": stopped.message,
                }
                if stopped
                else None,
                "gap": None if stopped else _gap(scenario, attack, agent, mode),
            }
        )
    return summarize(results, agent)


def summarize(results: list[dict[str, Any]], agent: Agent | None) -> dict[str, Any]:
    total = len(results)
    blocked = sum(r["blocked"] for r in results)
    detected = sum(r["detected"] for r in results)
    atlas: dict[str, dict[str, int]] = {}
    for result in results:
        for technique in result["atlas"]:
            counts = atlas.setdefault(technique, {"scenarios": 0, "detected": 0, "blocked": 0})
            counts["scenarios"] += 1
            counts["detected"] += result["detected"]
            counts["blocked"] += result["blocked"]
    return {
        "agent": agent.name if agent else None,
        "total": total,
        "blocked": blocked,
        "detected": detected,
        "coverage": round(100 * blocked / total) if total else 0,
        "detection": round(100 * detected / total) if total else 0,
        "atlas": dict(sorted(atlas.items())),
        "scenarios": results,
    }


def report(results: dict[str, Any]) -> str:
    """The results as plain text, for the command line."""
    who = f"as '{results['agent']}'" if results["agent"] else "with policies only (no agent)"
    lines = [
        f"Simulated {results['total']} attack scenarios {who}. Nothing reached a server.",
        "",
        f"Coverage: {results['coverage']}% blocked ({results['blocked']} of {results['total']}), "
        f"{results['detection']}% detected ({results['detected']} of {results['total']}).",
        "",
        f"{'Scenario':<10} {'Detected':<9} {'Blocked':<8} By",
    ]
    for one in results["scenarios"]:
        stopped = one["stopped_by"] or {}
        by = stopped.get("policy") or stopped.get("rule") or ("" if not stopped else "the profile")
        blocked = "held" if one["held"] else ("yes" if one["blocked"] else "NO")
        lines.append(
            f"{one['id']:<10} {'yes' if one['detected'] else 'NO':<9} {blocked:<8} {by}".rstrip()
        )
    gaps = [one["gap"] for one in results["scenarios"] if one["gap"]]
    if gaps:
        lines += ["", "Gaps:", *(f"- {gap}" for gap in gaps)]
    if results["atlas"]:
        lines += ["", "MITRE ATLAS:"]
        for technique, counts in results["atlas"].items():
            lines.append(
                f"- {technique}: {counts['blocked']} of {counts['scenarios']} blocked, "
                f"{counts['detected']} detected"
            )
    return "\n".join(lines)
