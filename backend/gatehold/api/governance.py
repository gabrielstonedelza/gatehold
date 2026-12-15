"""AI governance (addendum 01): AI-BOM (A9), simulation (A12), reports (A13), templates (A14)."""

import json
import os
from datetime import date, datetime, timedelta
from typing import Annotated, Any, Literal

import anyio
from anyio import to_thread
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlmodel import Session as DbSession
from sqlmodel import col, or_, select

from gatehold.api.auth import Admin, Analyst, Viewer
from gatehold.control import ProfileMode, ReportType
from gatehold.governance import aibom, reports, templates
from gatehold.policy.profile import Rule
from gatehold.policy.profiles import FromFileError
from gatehold.simulation import simulate
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import Agent, AgentRegister, Report, SimulationRun, now
from gatehold.store.store import Store

router = APIRouter()


def _store(request: Request) -> Store:
    store: Store = request.app.state.store
    return store


Stored = Annotated[Store, Depends(_store)]


@router.get("/aibom", response_class=Response)
async def export_aibom(
    _: Analyst,
    store: Stored,
    format: Annotated[Literal["cyclonedx", "csv"], Query()] = "cyclonedx",
) -> Response:
    """Agents, MCP servers, tools, pins and profiles, as CycloneDX 1.6 JSON or CSV."""

    def make() -> dict[str, object]:
        with DbSession(store.database) as db:
            return aibom.build(db)

    bom = await to_thread.run_sync(make)
    day = now().date().isoformat()
    if format == "csv":
        return Response(
            aibom.to_csv(bom),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="gatehold-aibom-{day}.csv"'},
        )
    return Response(
        json.dumps(bom, indent=2, ensure_ascii=False),
        media_type="application/vnd.cyclonedx+json",
        headers={"Content-Disposition": f'attachment; filename="gatehold-aibom-{day}.cdx.json"'},
    )


# --- Simulation (A12)

_simulating = anyio.Lock()
"""One at a time: a run replays every scenario, which takes a while."""


class ScenarioView(BaseModel):
    id: str
    name: str
    classes: list[str]
    atlas: list[str]


class SimulationView(BaseModel):
    id: str
    ts: datetime
    scenario_ids: list[str]
    agent: str | None
    triggered_by: str
    results: dict[str, Any]

    @classmethod
    def of(cls, run: SimulationRun, *, full: bool = True) -> "SimulationView":
        results = (
            run.results if full else {k: v for k, v in run.results.items() if k != "scenarios"}
        )
        return cls(**run.model_dump(exclude={"results"}), results=results)


class Simulate(BaseModel):
    scenario: str = Field(default=simulate.ALL, min_length=1, max_length=40)
    """``all``, a class such as ``GH-03``, or one scenario such as ``GH-03-02``."""
    agent: str | None = Field(default=None, max_length=200)
    """By name or id. Its profile and grants apply; without one, only policies do."""


@router.get("/simulations/scenarios")
def list_scenarios(_: Viewer) -> list[ScenarioView]:
    return [
        ScenarioView(id=s.id, name=s.name, classes=s.classes, atlas=s.atlas)
        for s in simulate.scenarios()
    ]


@router.get("/simulations")
def list_simulations(_: Viewer, store: Stored) -> list[SimulationView]:
    """Newest first, without the results of each scenario."""
    return [SimulationView.of(run, full=False) for run in store.simulations.everyone()]


@router.get("/simulations/{run_id}")
def get_simulation(run_id: str, _: Viewer, store: Stored) -> SimulationView:
    run = store.simulations.get(run_id)
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such simulation.")
    return SimulationView.of(run)


@router.post("/simulations", status_code=status.HTTP_201_CREATED)
async def run_simulation(
    wanted: Simulate, principal: Analyst, store: Stored, request: Request
) -> SimulationView:
    """Replay attacks as a dry run, decided by what is in force now. Nothing reaches a server."""
    try:
        chosen = simulate.select_scenarios(wanted.scenario)
    except simulate.UnknownScenarioError as error:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(error)) from None
    agent = None
    if wanted.agent:
        with DbSession(store.database) as db:
            agent = db.exec(
                select(Agent)
                .where(or_(Agent.id == wanted.agent, Agent.name == wanted.agent))
                .order_by(col(Agent.last_seen).desc())
            ).first()
        if agent is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "No such agent.")
    probing = request.app.state.settings.probing_denials
    if _simulating.locked():
        raise HTTPException(status.HTTP_409_CONFLICT, "A simulation is running. Try again soon.")
    async with _simulating:
        results = await to_thread.run_sync(lambda: simulate.run(store, chosen, agent, probing))
        run = await to_thread.run_sync(
            lambda: store.simulations.add(
                [s.id for s in chosen],
                agent.name if agent else None,
                results,
                actor=principal.actor,
            )
        )
    return SimulationView.of(run)


# --- Compliance reports (A13)

LONGEST_PERIOD = timedelta(days=366)


class ReportView(BaseModel):
    id: str
    type: ReportType
    title: str
    period: str
    generated_at: datetime
    generated_by: str

    @classmethod
    def of(cls, report: Report) -> "ReportView":
        return cls(**report.model_dump(exclude={"file_path"}), title=reports.TITLES[report.type])


class ReportText(ReportView):
    markdown: str


class Generate(BaseModel):
    type: ReportType
    start: date
    end: date
    """Included."""


@router.get("/reports")
def list_reports(_: Viewer, store: Stored) -> list[ReportView]:
    return [ReportView.of(report) for report in store.reports.everyone()]


@router.post("/reports", status_code=status.HTTP_201_CREATED)
async def generate_report(
    wanted: Generate, principal: Analyst, store: Stored, request: Request
) -> ReportText:
    if wanted.end < wanted.start or wanted.end - wanted.start > LONGEST_PERIOD:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "The period is from 1 day to a year."
        )
    period = reports.Period(wanted.start, wanted.end)
    text = await to_thread.run_sync(lambda: reports.generate(store, wanted.type, period))
    folder = request.app.state.settings.data_dir / "reports"
    stamp = now().strftime("%Y%m%dT%H%M%S%f")
    name = f"{wanted.type.value}-{period.start}-{period.end}-{stamp}.md"

    def save() -> Report:
        folder.mkdir(mode=0o700, exist_ok=True)
        # Only for the people who may see it in the console.
        with os.fdopen(
            os.open(folder / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w"
        ) as f:
            f.write(text)
        return store.reports.add(wanted.type, str(period), f"reports/{name}", actor=principal.actor)

    report = await to_thread.run_sync(save)
    return ReportText(**ReportView.of(report).model_dump(), markdown=text)


@router.get("/reports/{report_id}")
def get_report(report_id: str, _: Viewer, store: Stored, request: Request) -> ReportText:
    report = store.reports.get(report_id)
    if report is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such report.")
    path = request.app.state.settings.data_dir / report.file_path
    try:
        text = path.read_text("utf-8")
    except OSError:
        raise HTTPException(status.HTTP_410_GONE, "The report's file is gone.") from None
    return ReportText(**ReportView.of(report).model_dump(), markdown=text)


# --- Profile templates (A14)


class TemplateView(BaseModel):
    id: str
    name: str
    description: str
    clients: list[str]
    risk: list[str]
    rules: list[Rule]
    caps: list[templates.CapAdvice]
    approvals: int
    """Rules whose calls wait for a person."""

    @classmethod
    def of(cls, template: templates.Template) -> "TemplateView":
        return cls(
            id=template.id,
            name=template.name,
            description=template.description,
            clients=[c.value for c in template.suited.clients],
            risk=[r.value for r in template.suited.risk],
            rules=template.rules,
            caps=template.caps,
            approvals=len(template.approvals),
        )


class Suggested(BaseModel):
    template_id: str
    reason: str


class ApplyTemplate(BaseModel):
    template_id: str = Field(max_length=100)
    caps: bool = False
    """Also add the template's recommended caps for this agent, which only alert."""


@router.get("/templates")
def list_templates(_: Viewer) -> list[TemplateView]:
    return [TemplateView.of(t) for t in templates.templates().values()]


@router.get("/agents/{agent_id}/template")
def suggest_template(agent_id: str, _: Viewer, store: Stored) -> Suggested:
    """The template that fits the agent's client and the risk level in its register."""
    with DbSession(store.database) as db:
        agent = db.get(Agent, agent_id)
        register = db.get(AgentRegister, agent_id)
    if agent is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such agent.")
    risk = register.risk_level if register else None
    chosen = templates.suggest(agent.client_type, risk)
    said = f"risk level {risk.value}" if risk else "no risk level yet (taken as medium)"
    return Suggested(
        template_id=chosen,
        reason=f"A {agent.client_type.value} client with {said}.",
    )


@router.post("/agents/{agent_id}/template")
async def apply_template(
    agent_id: str, wanted: ApplyTemplate, principal: Admin, store: Stored
) -> TemplateView:
    """Replace the agent's rules with the template's, in learning mode: nothing is blocked."""
    template = templates.templates().get(wanted.template_id)
    if template is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such template.")
    try:
        row, _ = await to_thread.run_sync(store.profiles.get, agent_id)
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such agent.") from None
    if row.mode is ProfileMode.ENFORCE:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This profile is enforced. Switch it to monitor or learning before replacing "
            "its rules.",
        )
    try:
        await to_thread.run_sync(
            lambda: templates.apply(
                store, agent_id, template.id, caps=wanted.caps, actor=principal.actor
            )
        )
    except FromFileError:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "This profile is defined in a file. Change it there."
        ) from None
    return TemplateView.of(template)
