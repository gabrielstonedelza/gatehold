"""Code Guard (addendum 02). Capture points report changes to code with the token that lets them
submit events. People see what changed, and administrators decide how strict a repository is."""

from datetime import datetime, timedelta
from typing import Annotated, Any

from anyio import to_thread
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
)

from gatehold.api.auth import Admin, StepUp, Viewer, check_bearer
from gatehold.api.body import read_body
from gatehold.api.ingest import refuse_enrolled, token_of
from gatehold.codeguard.diff import DiffError
from gatehold.codeguard.names import (
    CapturePoint,
    CodeDecision,
    CodeMode,
    FindingSource,
    FindingStatus,
    Zone,
)
from gatehold.codeguard.report import ChangeReport, PromptReport, SessionId
from gatehold.config import Settings
from gatehold.events import Confidence, Severity
from gatehold.store.code import Who
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import CodeChange, CodeGuardConfig, Repo, now
from gatehold.store.store import Store

router = APIRouter(prefix="/code")

MAX_REPORT_BYTES = 32_000_000
LONGEST_SUPPRESSION = timedelta(days=366)


def _store(request: Request) -> Store:
    store: Store = request.app.state.store
    return store


Stored = Annotated[Store, Depends(_store)]


# --- For capture points


class Judged(BaseModel):
    id: str
    reference: str
    path: str
    zones: list[str]
    decision: CodeDecision


async def _read[T: BaseModel](request: Request, model: type[T]) -> T:
    """Without the details of what is wrong, which quote the code."""
    check_bearer(request, request.app.state.ingest_token)
    try:
        return model.model_validate_json(await read_body(request, MAX_REPORT_BYTES))
    except ValidationError:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT) from None


async def _who(request: Request, store: Store, session: SessionId, host: str) -> Who:
    settings: Settings = request.app.state.settings
    token = await token_of(request)
    who = Who.of(session, host, token, settings.unenrolled_clients != "allow")
    if token is None:
        refuse_enrolled(store, {who.agent_id})
    elif not store.enrollment.was_used(token):
        await to_thread.run_sync(store.enrollment.used, token)
    return who


@router.post("/changes")
async def report_changes(request: Request, store: Stored) -> list[Judged]:
    report = await _read(request, ChangeReport)
    who = await _who(request, store, report.session, report.repo.host) if report.session else None
    try:
        rows = await to_thread.run_sync(store.code.record, report, who)
    except DiffError:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "The diff cannot be read."
        ) from None
    return [
        Judged(
            id=row.id,
            reference=row.reference,
            path=row.file_path,
            zones=row.zones,
            decision=row.decision,
        )
        for row in rows
    ]


@router.post("/prompts", status_code=status.HTTP_204_NO_CONTENT)
async def report_prompt(request: Request, store: Stored) -> None:
    report = await _read(request, PromptReport)
    who = await _who(request, store, report.session, report.host)
    await to_thread.run_sync(store.code.add_prompt, report, who)


# --- For people


class RepoView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    host: str
    remote_url: str | None
    mode: CodeMode
    engines_available: dict[str, Any]
    created_at: datetime
    last_seen: datetime


class ChangeView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    reference: str
    ts: datetime
    repo_id: str
    agent_id: str | None
    session_id: str | None
    capture_point: CapturePoint
    branch: str | None
    commit_sha: str | None
    file_path: str
    old_path: str | None
    kind: str
    lines_added: int
    lines_removed: int
    zones: list[str]
    decision: CodeDecision
    approval_request_id: str | None


class FindingView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    class_code: str
    rule_id: str
    severity: Severity
    confidence: Confidence
    line_start: int | None
    line_end: int | None
    explanation: str
    fix_hint: str
    cwe_ids: list[str]
    attack_ids: list[str]
    source: FindingSource
    status: FindingStatus


class ChangeDetail(ChangeView):
    hunk_hash: str
    diff_redacted: str
    """Empty once the retention time has passed."""
    task_prompt: str | None
    findings: list[FindingView]


class ModeChange(BaseModel):
    mode: CodeMode


type Entry = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]


class Suppression(BaseModel):
    """Silences one rule for some files, for a while."""

    model_config = ConfigDict(extra="forbid")

    rule: Entry
    path: Entry
    reason: Entry
    expires_at: AwareDatetime

    @field_validator("expires_at")
    @classmethod
    def _soon(cls, value: datetime) -> datetime:
        if value > now() + LONGEST_SUPPRESSION:
            raise ValueError("it can last a year at most")
        return value


class ConfigIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allow_domains: list[Entry] = Field(default=[], max_length=1_000)
    allow_packages: list[Entry] = Field(default=[], max_length=1_000)
    suppressions: list[Suppression] = Field(default=[], max_length=1_000)


class ConfigView(ConfigIn):
    updated_at: datetime | None
    updated_by: str | None

    @classmethod
    def of(cls, config: CodeGuardConfig) -> "ConfigView":
        return cls.model_validate(
            {
                **config.model_dump(exclude={"repo_id", "updated_at"}),
                "updated_at": config.updated_at if config.updated_by else None,
            }
        )


def _missing(what: str) -> HTTPException:
    return HTTPException(status.HTTP_404_NOT_FOUND, f"No such {what}.")


@router.get("/repos")
def list_repos(_: Viewer, store: Stored) -> list[RepoView]:
    """Last changed first."""
    return [RepoView.model_validate(repo) for repo in store.code.repos()]


@router.get("/repos/{repo_id}")
def get_repo(repo_id: str, _: Viewer, store: Stored) -> RepoView:
    try:
        return RepoView.model_validate(store.code.repo(repo_id))
    except NotFoundError:
        raise _missing("repository") from None


@router.patch("/repos/{repo_id}", dependencies=[StepUp])
async def set_mode(repo_id: str, change: ModeChange, principal: Admin, store: Stored) -> RepoView:
    def apply() -> Repo:
        return store.code.set_mode(repo_id, change.mode, actor=principal.actor)

    try:
        return RepoView.model_validate(await to_thread.run_sync(apply))
    except NotFoundError:
        raise _missing("repository") from None


@router.get("/repos/{repo_id}/config")
def get_config(repo_id: str, _: Viewer, store: Stored) -> ConfigView:
    try:
        return ConfigView.of(store.code.config(repo_id))
    except NotFoundError:
        raise _missing("repository") from None


@router.put("/repos/{repo_id}/config", dependencies=[StepUp])
async def set_config(repo_id: str, given: ConfigIn, principal: Admin, store: Stored) -> ConfigView:
    def apply() -> CodeGuardConfig:
        return store.code.set_config(
            repo_id,
            allow_domains=given.allow_domains,
            allow_packages=given.allow_packages,
            suppressions=[one.model_dump(mode="json") for one in given.suppressions],
            actor=principal.actor,
        )

    try:
        return ConfigView.of(await to_thread.run_sync(apply))
    except NotFoundError:
        raise _missing("repository") from None


@router.get("/changes")
def list_changes(
    _: Viewer,
    store: Stored,
    repo_id: str | None = None,
    agent_id: str | None = None,
    session_id: str | None = None,
    commit_sha: str | None = None,
    capture_point: CapturePoint | None = None,
    decision: CodeDecision | None = None,
    zone: Zone | None = None,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[ChangeView]:
    """Newest first."""
    found: list[CodeChange] = store.code.changes(
        limit=limit,
        offset=offset,
        zone=zone.value if zone else None,
        since=since,
        until=until,
        repo_id=repo_id,
        agent_id=agent_id,
        session_id=session_id,
        commit_sha=commit_sha,
        capture_point=capture_point,
        decision=decision,
    )
    return [ChangeView.model_validate(row) for row in found]


@router.get("/changes/{key}")
def get_change(key: str, _: Viewer, store: Stored) -> ChangeDetail:
    """By id, or by a reference such as CG-7KQ2M9XA."""
    try:
        change, findings, task = store.code.change(key)
    except NotFoundError:
        raise _missing("change") from None
    return ChangeDetail(
        **ChangeView.model_validate(change).model_dump(),
        hunk_hash=change.hunk_hash,
        diff_redacted=change.diff_redacted,
        task_prompt=task.prompt_redacted if task else None,
        findings=[FindingView.model_validate(finding) for finding in findings],
    )
