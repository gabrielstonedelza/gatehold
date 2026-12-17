"""Exporters, and one-time exports."""

from collections.abc import Iterator
from datetime import datetime
from typing import Annotated, Any, Literal, NoReturn

from anyio import to_thread
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints
from sqlmodel import Session as DbSession
from sqlmodel import select

from gatehold.api.auth import Admin, Analyst, StepUp
from gatehold.events import Severity
from gatehold.exporters.dispatcher import Dispatcher, link
from gatehold.exporters.formats import cef, to_json
from gatehold.store.accounts import ConflictError
from gatehold.store.exporters import Exporters, InvalidError, Plan
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import Agent, Case, Detection, Exporter, ExporterType, McpServer, Subject
from gatehold.store.outbox import case_data, detection_data, message_data
from gatehold.store.store import Store
from gatehold.store.vault import NoKeyError, WrongKeyError

router = APIRouter(prefix="/exporters")
once = APIRouter()

PAGE = 500


class ExporterView(BaseModel):
    id: str
    name: str
    type: ExporterType
    enabled: bool
    subjects: list[Subject]
    min_severity: Severity
    include_excerpts: bool
    target: str | None
    """Missing if the configuration cannot be decrypted."""
    config: dict[str, Any]
    """Without credentials."""
    credentials: list[str]
    """Those that are set, which are never shown."""
    sent_at: datetime | None
    waiting: int
    """Deliveries to come."""
    lost: int
    """Entries that were given up."""
    problem: str | None
    failing_since: datetime | None


class ExporterChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
    config: dict[str, Any]
    """With a ``type``. When changing an exporter, fields that are left out stay as they are."""
    enabled: bool = True
    subjects: Annotated[list[Subject], Field(min_length=1, max_length=len(Subject))] = [
        Subject.DETECTIONS,
        Subject.CASES,
    ]
    min_severity: Severity = Severity.INFO
    include_excerpts: bool = False

    def plan(self) -> Plan:
        return Plan(
            name=self.name,
            config=self.config,
            enabled=self.enabled,
            subjects=frozenset(self.subjects),
            min_severity=self.min_severity,
            include_excerpts=self.include_excerpts,
        )


class Tested(BaseModel):
    delivered: bool
    problem: str | None


def _exporters(request: Request) -> Exporters:
    store: Store = request.app.state.store
    return store.exporters


Stored = Annotated[Exporters, Depends(_exporters)]


def _refuse(error: Exception) -> NoReturn:
    if isinstance(error, NotFoundError):
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    if isinstance(error, InvalidError):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(error)) from None
    raise HTTPException(status.HTTP_409_CONFLICT, str(error)) from None


_PROBLEMS = (NotFoundError, InvalidError, ConflictError, NoKeyError)


def _view(request: Request, exporter: Exporter, waiting: int) -> ExporterView:
    exporters = _exporters(request)
    dispatcher: Dispatcher = request.app.state.dispatcher
    state = dispatcher.state(exporter.id)
    problem = state.error
    target, config, credentials = None, {}, []
    try:
        stored = exporters.config(exporter)
        target, config, credentials = stored.target, stored.shown(), stored.secrets_set()
    except WrongKeyError as error:
        problem = str(error)
    return ExporterView(
        **exporter.model_dump(exclude={"config_encrypted", "position", "created_at"}),
        target=target,
        config=config,
        credentials=credentials,
        waiting=waiting,
        problem=problem,
        failing_since=state.failing_since,
    )


def _one(request: Request, exporter_id: str) -> ExporterView:
    exporters = _exporters(request)
    exporter = exporters.get(exporter_id)
    return _view(request, exporter, exporters.count_waiting([exporter])[exporter_id])


async def _reload(request: Request, changed: str) -> None:
    dispatcher: Dispatcher = request.app.state.dispatcher
    await dispatcher.reload(changed)


@router.get("")
def list_exporters(_: Admin, exporters: Stored, request: Request) -> list[ExporterView]:
    found = exporters.all()
    waiting = exporters.count_waiting(found)
    return [_view(request, exporter, waiting[exporter.id]) for exporter in found]


# The work is done in threads, and only following the change needs the event loop.


def _create(change: ExporterChange, principal: Admin, exporters: Stored) -> str:
    try:
        return exporters.create(change.plan(), actor=principal.actor)
    except _PROBLEMS as error:
        _refuse(error)


def _update(exporter_id: str, change: ExporterChange, principal: Admin, exporters: Stored) -> str:
    try:
        exporters.update(exporter_id, change.plan(), actor=principal.actor)
    except _PROBLEMS as error:
        _refuse(error)
    return exporter_id


def _delete(exporter_id: str, principal: Admin, exporters: Stored) -> str:
    try:
        exporters.delete(exporter_id, actor=principal.actor)
    except NotFoundError as error:
        _refuse(error)
    return exporter_id


def _get(exporter_id: str, _: Admin, exporters: Stored) -> Exporter:
    try:
        return exporters.get(exporter_id)
    except NotFoundError as error:
        _refuse(error)


@router.post("", status_code=status.HTTP_201_CREATED, dependencies=[StepUp])
async def create_exporter(
    exporter_id: Annotated[str, Depends(_create)], request: Request
) -> ExporterView:
    await _reload(request, exporter_id)
    return await to_thread.run_sync(_one, request, exporter_id)


@router.put("/{exporter_id}", dependencies=[StepUp])
async def update_exporter(
    changed: Annotated[str, Depends(_update)], request: Request
) -> ExporterView:
    """Credentials have to be given again if the destination changes."""
    await _reload(request, changed)
    return await to_thread.run_sync(_one, request, changed)


@router.delete("/{exporter_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[StepUp])
async def delete_exporter(deleted: Annotated[str, Depends(_delete)], request: Request) -> None:
    await _reload(request, deleted)


@router.post("/{exporter_id}/test")
async def test_exporter(
    exporter: Annotated[Exporter, Depends(_get)],
    principal: Admin,
    exporters: Stored,
    request: Request,
) -> Tested:
    """Send a test event now, also if the exporter is switched off."""
    dispatcher: Dispatcher = request.app.state.dispatcher
    problem = await dispatcher.test(exporter)

    def note() -> None:
        exporters.note_test(exporter, problem, actor=principal.actor)

    await to_thread.run_sync(note)
    return Tested(delivered=problem is None, problem=problem)


# --- Once


def _rows(store: Store, what: Subject, since: datetime) -> Iterator[tuple[str, datetime, Any]]:
    """The kind, time and data of everything there is, oldest first. Messages: newest first."""
    with DbSession(store.database) as db:
        if what is Subject.MESSAGES:
            agents = dict(db.exec(select(Agent.id, Agent.name)).all())
            servers = dict(db.exec(select(McpServer.id, McpServer.name)).all())
            before: tuple[datetime, str] | None = None
            while found := store.events.search(limit=PAGE, since=since, before=before):
                for event in store.events.load(found):
                    data = message_data(event, agents, servers)
                    yield "message", event.ts, data
                before = (found[-1][1], found[-1][0])
            return
        table: Any = Detection if what is Subject.DETECTIONS else Case
        moment = table.ts if what is Subject.DETECTIONS else table.created_at
        ids = db.exec(select(table.id).where(moment >= since).order_by(moment, table.id)).all()
        for row_id in ids:
            row = db.get(table, row_id)
            if isinstance(row, Detection):
                yield "detection", row.ts, detection_data(db, row)
            elif isinstance(row, Case):
                yield "case", row.created_at, case_data(db, row)
            db.expunge_all()


@once.get("/export", response_class=StreamingResponse)
def export(
    _: Analyst,
    request: Request,
    what: Subject,
    since: AwareDatetime,
    format: Literal["jsonl", "cef"] = "jsonl",
) -> StreamingResponse:
    """What is stored, one entry per line, in the same form as exporters send it."""
    store: Store = request.app.state.store
    console = request.app.state.settings.console_origin
    if what is Subject.REGISTER:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "The digest is only sent, not kept."
        )
    if what is Subject.APPROVALS:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "Approval requests are only sent, not kept."
        )

    def lines() -> Iterator[str]:
        for kind, ts, data in _rows(store, what, since):
            item = {
                "id": data["id"],
                "type": kind,
                "ts": ts.isoformat(),
                "url": link(what, data["id"], console),
                "data": data,
            }
            yield (cef(item) if format == "cef" else to_json(item)) + "\n"

    return StreamingResponse(
        lines(),
        media_type="application/x-ndjson" if format == "jsonl" else "text/plain; charset=utf-8",
    )
