"""Case endpoints."""

import re
from datetime import datetime
from typing import Annotated, Any, Literal, NoReturn

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlmodel import Session as DbSession
from sqlmodel import col, func, select

from gatehold.api.auth import Analyst, Viewer
from gatehold.api.detections import DetectionView, find_evidence
from gatehold.api.inventory import Db, Limit, Offset
from gatehold.events import Severity
from gatehold.store.accounts import ConflictError
from gatehold.store.cases import Cases, notes
from gatehold.store.events import summary
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import AuditLog, Case, CaseStatus, Detection, Role, User
from gatehold.store.store import Store

router = APIRouter(prefix="/cases")

Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]
Text = Annotated[str, Field(max_length=20_000)]
Ids = Annotated[list[str], Field(max_length=200)]

MAX_TIMELINE_DETECTIONS = 200


def _cases(request: Request) -> Cases:
    cases: Cases = request.app.state.store.cases
    return cases


Stored = Annotated[Cases, Depends(_cases)]


class _View(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class PersonView(_View):
    id: str
    email: str


class CaseView(_View):
    id: str
    title: str
    severity: Severity
    status: CaseStatus
    assignee: PersonView | None
    created_at: datetime
    updated_at: datetime
    detections: int


class NoteView(BaseModel):
    id: str
    author: str
    body: str
    created_at: datetime


class CaseDetail(CaseView):
    summary: str
    ai_summary: str | None
    ai_summary_at: datetime | None
    ai_summary_model: str | None
    detection_list: list[DetectionView]
    """Oldest first."""
    notes: list[NoteView]


class NewCase(BaseModel):
    title: Title
    severity: Severity | None = None
    """If not given, that of the most severe detection."""
    summary: Text = ""
    detection_ids: Ids = []


class CaseChange(BaseModel):
    """Only what is given is changed."""

    model_config = ConfigDict(extra="forbid")

    title: Title | None = None
    severity: Severity | None = None
    status: CaseStatus | None = None
    assignee: str | None = None
    """A user's id, or null for nobody."""
    summary: Text | None = None


class AddedDetections(BaseModel):
    detection_ids: Annotated[Ids, Field(min_length=1)]


class NewNote(BaseModel):
    body: Annotated[Text, Field(min_length=1)]


class Moment(BaseModel):
    ts: datetime
    kind: Literal["opened", "detection", "event", "note", "change"]
    actor: str | None = None
    data: dict[str, Any]


def _view(case: Case, assignee: User | None, detections: int) -> dict[str, Any]:
    return {
        **case.model_dump(),
        "assignee": PersonView.model_validate(assignee) if assignee else None,
        "detections": detections,
    }


def _missing() -> NoReturn:
    raise HTTPException(status.HTTP_404_NOT_FOUND) from None


def _conflict(error: ConflictError) -> NoReturn:
    raise HTTPException(status.HTTP_409_CONFLICT, str(error)) from None


@router.get("")
def list_cases(
    _: Viewer,
    db: Db,
    status: CaseStatus | None = None,
    severity: Severity | None = None,
    assignee: str | None = None,
    limit: Limit = 100,
    offset: Offset = 0,
) -> list[CaseView]:
    """Most recently changed first."""
    counted = (
        select(func.count()).where(Detection.case_id == Case.id).correlate(Case).scalar_subquery()
    )
    query = (
        select(Case, User, counted)
        .join(User, col(Case.assignee) == User.id, isouter=True)
        .order_by(col(Case.updated_at).desc(), Case.id)
    )
    for column, wanted in (
        (Case.status, status),
        (Case.severity, severity),
        (Case.assignee, assignee),
    ):
        if wanted is not None:
            query = query.where(col(column) == wanted)
    return [CaseView(**_view(*row)) for row in db.exec(query.limit(limit).offset(offset))]


@router.get("/assignees")
def list_assignees(_: Viewer, db: Db) -> list[PersonView]:
    """People whom a case can be assigned to."""
    people = db.exec(
        select(User)
        .where(col(User.active).is_(True), User.role != Role.VIEWER)
        .order_by(User.email)
    )
    return [PersonView.model_validate(person) for person in people]


def _detections(db: DbSession, case_id: str) -> list[Detection]:
    return list(
        db.exec(select(Detection).where(Detection.case_id == case_id).order_by(col(Detection.ts)))
    )


@router.get("/{case_id}")
def get_case(case_id: str, _: Viewer, db: Db) -> CaseDetail:
    case = db.get(Case, case_id)
    if case is None:
        _missing()
    found = _detections(db, case_id)
    assignee = db.get(User, case.assignee) if case.assignee else None
    return CaseDetail(
        **_view(case, assignee, len(found)),
        detection_list=[DetectionView.model_validate(detection) for detection in found],
        notes=[
            NoteView(id=note.id, author=author, body=note.body, created_at=note.created_at)
            for note, author in notes(db, case_id)
        ],
    )


@router.post("", status_code=status.HTTP_201_CREATED)
def create_case(new: NewCase, principal: Analyst, cases: Stored, db: Db) -> CaseDetail:
    try:
        case_id = cases.create(
            new.title,
            severity=new.severity,
            summary=new.summary,
            detection_ids=new.detection_ids,
            actor=principal.actor,
        )
    except NotFoundError:
        _missing()
    except ConflictError as error:
        _conflict(error)
    return get_case(case_id, principal, db)


@router.patch("/{case_id}")
def update_case(
    case_id: str, change: CaseChange, principal: Analyst, cases: Stored, db: Db
) -> CaseDetail:
    """Resolving a case also resolves its open detections. A closed case can only be reopened, by
    investigating it again."""
    changes = {
        name: getattr(change, name)
        for name in change.model_fields_set
        if name == "assignee" or getattr(change, name) is not None
    }
    try:
        cases.update(case_id, changes, actor=principal.actor)
    except NotFoundError:
        _missing()
    except ConflictError as error:
        _conflict(error)
    return get_case(case_id, principal, db)


@router.post("/{case_id}/detections")
def add_detections(
    case_id: str, added: AddedDetections, principal: Analyst, cases: Stored, db: Db
) -> CaseDetail:
    try:
        cases.add_detections(case_id, added.detection_ids, actor=principal.actor)
    except NotFoundError:
        _missing()
    except ConflictError as error:
        _conflict(error)
    return get_case(case_id, principal, db)


@router.delete("/{case_id}/detections/{detection_id}")
def remove_detection(
    case_id: str, detection_id: str, principal: Analyst, cases: Stored, db: Db
) -> CaseDetail:
    try:
        cases.remove_detection(case_id, detection_id, actor=principal.actor)
    except NotFoundError:
        _missing()
    return get_case(case_id, principal, db)


@router.post("/{case_id}/notes", status_code=status.HTTP_201_CREATED)
def add_note(case_id: str, note: NewNote, principal: Analyst, cases: Stored, db: Db) -> CaseDetail:
    """Notes cannot be changed. Secrets in them are removed."""
    author = principal.user.id if principal.user else None
    try:
        cases.add_note(case_id, note.body, author=author, actor=principal.actor)
    except NotFoundError:
        _missing()
    return get_case(case_id, principal, db)


@router.delete("/{case_id}/ai-summary")
def remove_ai_summary(case_id: str, principal: Analyst, cases: Stored, db: Db) -> CaseDetail:
    try:
        cases.remove_ai_summary(case_id, actor=principal.actor)
    except NotFoundError:
        _missing()
    return get_case(case_id, principal, db)


@router.get("/{case_id}/timeline")
def get_timeline(case_id: str, _: Viewer, db: Db, request: Request) -> list[Moment]:
    """Everything that happened, oldest first. MCP messages past retention are missing."""
    case = db.get(Case, case_id)
    if case is None:
        _missing()
    return _timeline(db, request.app.state.store, case)


def _timeline(db: DbSession, store: Store, case: Case) -> list[Moment]:
    moments = [Moment(ts=case.created_at, kind="opened", data={})]
    seen = set()
    for detection in _detections(db, case.id)[:MAX_TIMELINE_DETECTIONS]:
        about = DetectionView.model_validate(detection).model_dump(mode="json")
        moments.append(Moment(ts=detection.ts, kind="detection", data=about))
        for event in find_evidence(store, detection):
            if event.id not in seen:
                seen.add(event.id)
                moments.append(Moment(ts=event.ts, kind="event", data=summary(event)))
    for note, author in notes(db, case.id):
        data = {"id": note.id, "body": note.body}
        moments.append(Moment(ts=note.created_at, kind="note", actor=author, data=data))
    changes = db.exec(
        select(AuditLog).where(
            AuditLog.target == f"case:{case.id}",
            col(AuditLog.action).not_in(["case.create", "case.add_note"]),
        )
    )
    for entry in changes:
        data = {"action": entry.action, **entry.detail}
        moments.append(Moment(ts=entry.ts, kind="change", actor=entry.actor, data=data))
    # At the same time: first what happened, then what was made of it.
    order = ["opened", "event", "detection", "change", "note"]
    return sorted(moments, key=lambda moment: (moment.ts, order.index(moment.kind)))


# --- Report


def _line(text: object) -> str:
    """Text from elsewhere, so that it cannot add links, images or headings to the report."""
    one_line = " ".join(str(text).split())
    return re.sub(r"([\\`*_{}\[\]()<>#+!|~&:@])", r"\\\1", one_line)


def _block(text: str) -> str:
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{text}\n{fence}"


def _when(ts: datetime) -> str:
    return f"{ts:%Y-%m-%d %H:%M:%S} UTC"


@router.get("/{case_id}/report", response_class=Response)
def get_report(case_id: str, _: Viewer, db: Db, request: Request) -> Response:
    """The case as a Markdown document."""
    case = db.get(Case, case_id)
    if case is None:
        _missing()
    assignee = db.get(User, case.assignee) if case.assignee else None
    parts = [
        f"# {_line(case.title)}",
        f"- Case: {case.id}\n- Severity: {case.severity}\n- Status: {case.status}\n"
        f"- Assigned to: {_line(assignee.email) if assignee else 'nobody'}\n"
        f"- Opened: {_when(case.created_at)}\n- Last changed: {_when(case.updated_at)}",
    ]
    if case.summary:
        parts += ["## Summary", _block(case.summary)]
    if case.ai_summary and case.ai_summary_at:
        parts += [
            "## AI summary",
            f"Written by {_line(case.ai_summary_model)}, {_when(case.ai_summary_at)}. "
            "Check it against the evidence below.",
            _block(case.ai_summary),
        ]
    parts.append("## Detections")
    for found in _detections(db, case_id):
        frameworks = ", ".join([*found.owasp_ids, *found.atlas_ids]) or "none"
        parts += [
            f"### {found.class_code}: {_line(found.title)}",
            f"- Severity: {found.severity}, confidence: {found.confidence}\n"
            f"- First seen: {_when(found.ts)}, occurrences: {found.occurrences}\n"
            f"- Status: {found.status}\n- OWASP and ATLAS: {frameworks}",
            _line(found.explanation),
        ]
        if found.excerpt:
            parts.append(_block(found.excerpt))
    parts.append("## Timeline")
    rows = []
    for moment in _timeline(db, request.app.state.store, case):
        data = moment.data
        if moment.kind == "event":
            what = f"{data['method']} {data['tool_name'] or ''} ({data['policy_decision']})"
        elif moment.kind == "detection":
            what = f"{data['class_code']} {data['title']}"
        elif moment.kind == "change":
            details = ", ".join(f"{k}: {v}" for k, v in data.items() if k != "action")
            what = f"{data['action']} ({details})"
        else:
            what = ""
        by = f" by {_line(moment.actor)}" if moment.actor else ""
        rows.append(f"- {_when(moment.ts)}, {moment.kind}{by}{': ' if what else ''}{_line(what)}")
    parts.append("\n".join(rows))
    written = notes(db, case_id)
    if written:
        parts.append("## Notes")
    for note, author in written:
        parts += [f"{_line(author)}, {_when(note.created_at)}", _block(note.body)]
    return Response(
        "\n\n".join(parts) + "\n",
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="case-{case.id[:8]}.md"'},
    )
