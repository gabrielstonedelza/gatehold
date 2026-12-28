"""AI governance (addendum 01): AI-BOM (A9), simulation (A12), reports (A13), templates (A14)."""

import json
from dataclasses import asdict
from datetime import date, datetime, timedelta
from typing import Annotated, Any, Literal

import anyio
from anyio import to_thread
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from sqlmodel import Session as DbSession
from sqlmodel import col, or_, select

from gatehold.api.auth import Admin, Analyst, Person, Principal, Viewer
from gatehold.control import ProfileMode, ReportType
from gatehold.governance import aibom, daily, reports, templates
from gatehold.policy.profile import Rule
from gatehold.policy.profiles import FromFileError
from gatehold.simulation import simulate
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import Agent, AgentRegister, Report, SimulationRun, now
from gatehold.store.options import DailyReport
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
    unread: bool
    """A daily report that whoever asks has not opened yet, nor a newer one."""

    @classmethod
    def of(cls, report: Report, read_until: datetime | None = None) -> "ReportView":
        return cls(
            **report.model_dump(exclude={"file_path"}),
            title=reports.TITLES[report.type],
            unread=read_until is not None
            and report.generated_by == daily.ACTOR
            and report.generated_at > read_until,
        )


def _read_until(principal: Principal, store: Store) -> datetime | None:
    return store.reports.read_until(principal.user.id) if principal.user else None


class ReportText(ReportView):
    markdown: str


class Generate(BaseModel):
    type: ReportType
    start: date
    end: date
    """Included."""


@router.get("/reports")
def list_reports(principal: Viewer, store: Stored) -> list[ReportView]:
    read_until = _read_until(principal, store)
    return [ReportView.of(report, read_until) for report in store.reports.everyone()]


@router.post("/reports", status_code=status.HTTP_201_CREATED)
async def generate_report(wanted: Generate, principal: Analyst, store: Stored) -> ReportText:
    if wanted.end < wanted.start or wanted.end - wanted.start > LONGEST_PERIOD:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "The period is from 1 day to a year."
        )
    period = reports.Period(wanted.start, wanted.end)
    text = await to_thread.run_sync(lambda: reports.generate(store, wanted.type, period))
    report = await to_thread.run_sync(
        lambda: store.reports.file(
            wanted.type, (period.start, period.end), text, actor=principal.actor
        )
    )
    return ReportText(**ReportView.of(report).model_dump(), markdown=text)


class DailyPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool
    time: str = Field(max_length=5)
    """Of day, like 18:00."""
    time_zone: str = Field(max_length=64)
    """Like ``Africa/Accra``."""


class DailyView(DailyPlan):
    next_at: datetime | None

    @classmethod
    def of(cls, store: Store) -> "DailyView":
        plan = store.options.daily_report
        return cls(
            **asdict(plan),
            next_at=daily.next_due(plan, now()) if plan.enabled else None,
        )


@router.get("/reports/daily")
def get_daily_report(_: Viewer, store: Stored) -> DailyView:
    """When Gatehold files a report on what agents did by itself."""
    return DailyView.of(store)


@router.put("/reports/daily")
def set_daily_report(wanted: DailyPlan, principal: Admin, store: Stored) -> DailyView:
    try:
        plan = DailyReport(**wanted.model_dump())
    except ValueError as error:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(error)) from None
    store.options.set_daily_report(plan, actor=principal.actor)
    return DailyView.of(store)


@router.get("/reports/{report_id}")
def get_report(report_id: str, principal: Viewer, store: Stored, request: Request) -> ReportText:
    report = store.reports.get(report_id)
    if report is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such report.")
    path = request.app.state.settings.data_dir / report.file_path
    try:
        text = path.read_text("utf-8")
    except OSError:
        raise HTTPException(status.HTTP_410_GONE, "The report's file is gone.") from None
    view = ReportView.of(report, _read_until(principal, store))
    return ReportText(**view.model_dump(), markdown=text)


@router.put("/reports/{report_id}/read", status_code=status.HTTP_204_NO_CONTENT)
def mark_report_read(report_id: str, principal: Person, store: Stored) -> None:
    """For the count of unread daily reports of whoever asks. Older ones count as read too."""
    report = store.reports.get(report_id)
    if report is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such report.")
    if principal.user and report.generated_by == daily.ACTOR:
        store.reports.mark_read(report, principal.user.id)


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
