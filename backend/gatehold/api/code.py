"""Code Guard (addendum 02). Capture points report changes to code with the token that lets them
submit events. People see what changed, and administrators decide how strict a repository is."""

from collections.abc import Iterator
from datetime import datetime, timedelta
from typing import Annotated, Any
from urllib.parse import urlencode

from anyio import to_thread
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
)

from gatehold.analyst.analyst import Analyst as AnalystService
from gatehold.analyst.analyst import OffError
from gatehold.api.auth import Admin, Analyst, StepUp, Viewer, check_bearer
from gatehold.api.body import read_body
from gatehold.api.ingest import refuse_enrolled, token_of
from gatehold.codeguard import tools
from gatehold.codeguard.catalog import ALL
from gatehold.codeguard.diff import DiffError
from gatehold.codeguard.names import (
    CapturePoint,
    CodeDecision,
    CodeMode,
    FindingSource,
    FindingStatus,
    OverrideScope,
    Zone,
)
from gatehold.codeguard.report import (
    CallReport,
    ChangeReport,
    CommandDone,
    CommandReport,
    FileReport,
    ProjectReport,
    PromptReport,
    ReadingReport,
    ScanReport,
    ScanStart,
    SessionId,
    SessionStart,
)
from gatehold.codeguard.rules import Action
from gatehold.codeguard.snapshots import Snapshots
from gatehold.config import Settings
from gatehold.events import Confidence, Severity
from gatehold.exporters.formats import to_json
from gatehold.store.code import NotStoppedError, StillWaitingError, Who
from gatehold.store.coverage import Coverage
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import CodeChange, CodeGuardConfig, ProjectCheck, Repo, Role, now
from gatehold.store.reviews import MOST_A_DAY
from gatehold.store.store import Store

router = APIRouter(prefix="/code")

MAX_REPORT_BYTES = 32_000_000
TRIAL = "installation"
"""The session that ``gatehold install`` names when it tries the connection."""
_STOPS = (CodeDecision.BLOCKED, CodeDecision.WAITING)
LONGEST_SUPPRESSION = timedelta(days=366)
LEDGER_PAGE = 500


def _store(request: Request) -> Store:
    store: Store = request.app.state.store
    return store


Stored = Annotated[Store, Depends(_store)]


# --- For capture points


class PointView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    rule: str
    severity: str
    title: str
    why: str
    advice: str
    line: int | None


class JudgedView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str | None
    """Missing for a change that is not recorded yet, because it is still to be committed."""
    reference: str | None
    path: str
    zones: list[str]
    decision: CodeDecision
    rules: list[str]
    findings: list[PointView] = []


class Notice(BaseModel):
    """For the notification on the person's computer."""

    what: str
    why: str
    path: str
    """In the console."""
    request: str | None
    """The approval request, if a person can still decide."""


def _notice(store: Store, verdict: "Verdict") -> Notice | None:
    """About the first change that was stopped."""
    stopped = [one for one in verdict.changes if one.decision in _STOPS]
    if not verdict.blocked or not stopped:
        return None
    first = next((one for one in stopped if one.decision is CodeDecision.WAITING), stopped[0])
    more = f", and {len(stopped) - 1} more" if len(stopped) > 1 else ""
    request = store.code.asked(first.id) if first.decision is CodeDecision.WAITING else None
    if request:
        path = f"/approvals?{urlencode({'open': request})}"
    elif first.reference:
        path = f"/approvals?{urlencode({'state': 'blocked', 'change': first.reference})}"
    else:
        path = "/approvals?state=blocked"
    return Notice(
        what=f"{first.path[:300]}{more}",
        why="; ".join(dict.fromkeys(one.why for one in first.findings))[:600],
        path=path,
        request=request,
    )


class Verdict(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    mode: CodeMode
    """The hook keeps it for when it cannot reach the server."""
    blocked: bool
    message: str
    """For the agent. Empty if there is nothing to say."""
    session_id: str | None
    changes: list[JudgedView]
    notice: Notice | None = None
    guide: str = ""
    """Why changes are blocked, and what to do: in the documentation in the console."""

    def guided(self, settings: Settings) -> "Verdict":
        if not self.blocked and not any(one.decision in _STOPS for one in self.changes):
            return self
        guide = f"{str(settings.console_url).rstrip('/')}/docs/why-blocked"
        message = f"{self.message}\nWhy, and what to do: {guide}" if self.message else ""
        return self.model_copy(update={"guide": guide, "message": message})


class Warned(BaseModel):
    message: str
    policies: list[dict[str, Any]] = []
    """As in ``CallVerdict``."""
    tags: list[str] | None = None
    """What kind of thing the agent read, if the hook asked for that."""
    nothing: bool = False
    """It only learned that there is nothing."""
    partial: bool = False


class CallVerdict(BaseModel):
    blocked: bool = False
    message: str = ""
    policies: list[dict[str, Any]] = []
    """Those that look at more than the one call. The hook keeps them for when it cannot reach the
    server."""
    notice: Notice | None = None


class Begun(BaseModel):
    policies: list[dict[str, Any]]


def _chained(store: Store) -> list[dict[str, Any]]:
    return [policy.model_dump(mode="json", exclude_unset=True) for policy in store.code.chained()]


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
    coverage: Coverage = request.app.state.coverage
    if request.headers.get("user-agent") == "gatehold-hook" and session.client_session != TRIAL:
        coverage.hook(host, request.headers.get("x-gatehold-hook"))
    who = Who.of(session, host, token, settings.unenrolled_clients != "allow")
    if token is None:
        refuse_enrolled(store, {who.agent_id})
    elif not store.enrollment.was_used(token):
        await to_thread.run_sync(store.enrollment.used, token)
    return who


async def _recorded(
    request: Request, store: Store, report: ChangeReport, who: Who | None
) -> Verdict:
    try:
        verdict = Verdict.model_validate(await to_thread.run_sync(store.code.record, report, who))
        verdict.notice = _notice(store, verdict)
        return verdict.guided(request.app.state.settings)
    except DiffError:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "The diff cannot be read."
        ) from None


@router.post("/changes")
async def report_changes(request: Request, store: Stored) -> Verdict:
    report = await _read(request, ChangeReport)
    who = await _who(request, store, report.session, report.repo.host) if report.session else None
    return await _recorded(request, store, report, who)


@router.post("/commands")
async def report_command(request: Request, store: Stored) -> Verdict:
    """A shell command, before it runs."""
    report = await _read(request, CommandReport)
    who = await _who(request, store, report.session, report.repo.host)
    verdict = Verdict.model_validate(await to_thread.run_sync(store.code.command, report, who))
    verdict.notice = _notice(store, verdict)
    verdict = verdict.guided(request.app.state.settings)
    if not verdict.blocked:
        snapshots: Snapshots = request.app.state.snapshots
        key = (who.agent_id, report.session.client_session, report.call_id)
        snapshots.keep(key, report.snapshot)
    return verdict


@router.post("/calls")
async def report_call(request: Request, store: Stored) -> CallVerdict:
    """A call that can send something, before it is made."""
    report = await _read(request, CallReport)
    who = await _who(request, store, report.session, report.repo.host)
    if not tools.known(report.tool):
        coverage: Coverage = request.app.state.coverage
        coverage.strange_tool(report.tool)
    policies = _chained(store)
    judged = await to_thread.run_sync(store.code.call, report, who)
    if judged is None:
        return CallVerdict(policies=policies)
    verdict = Verdict.model_validate(judged).guided(request.app.state.settings)
    return CallVerdict(
        blocked=verdict.blocked,
        message=verdict.message if verdict.blocked else "",
        policies=policies,
        notice=_notice(store, verdict),
    )


@router.post("/sessions")
async def report_session(request: Request, store: Stored) -> Begun:
    """Claude Code begins a session. Its hook learns which policies depend on it."""
    report = await _read(request, SessionStart)
    await _who(request, store, report.session, report.host)
    return Begun(policies=_chained(store))


@router.post("/commands/done")
async def report_command_done(request: Request, store: Stored) -> Verdict:
    """What a shell command changed. This cannot be blocked anymore."""
    report = await _read(request, CommandDone)
    who = await _who(request, store, report.session, report.repo.host)
    snapshots: Snapshots = request.app.state.snapshots
    before = snapshots.take((who.agent_id, report.session.client_session, report.call_id))
    changes = ChangeReport(
        repo=report.repo,
        capture_point=CapturePoint.AGENT_HOOK,
        stage="done",
        session=report.session,
        files=[
            FileReport(path=file.path, before=old, after=file.after)
            for file in report.files
            if (old := before.get(file.path, file.committed)) != file.after
        ],
    )
    return await _recorded(request, store, changes, who)


class ScanRules(BaseModel):
    """What the scanners may ask others."""

    package_checks: bool
    private_packages: list[str]


@router.post("/scans/start")
async def start_scan(request: Request, store: Stored) -> ScanRules:
    """Which scanners a developer's computer has. Answers what they may look up."""
    report = await _read(request, ScanStart)
    await to_thread.run_sync(store.code.start_scan, report)
    options = store.options
    return ScanRules(
        package_checks=options.package_checks, private_packages=options.private_packages
    )


@router.post("/scans", status_code=status.HTTP_204_NO_CONTENT)
async def report_scan(request: Request, store: Stored) -> None:
    """What the scanners found."""
    report = await _read(request, ScanReport)
    who = await _who(request, store, report.session, report.repo.host) if report.session else None
    await to_thread.run_sync(store.code.scanned, report, who)


@router.post("/readings")
async def report_reading(request: Request, store: Stored) -> Warned:
    """What the agent got from a tool of its own, to look for instructions in it."""
    report = await _read(request, ReadingReport)
    who = await _who(request, store, report.session, report.host)
    message = await to_thread.run_sync(store.code.reading, report, who) or ""
    policies = _chained(store)
    if report.given is None:
        return Warned(message=message, policies=policies)
    learned = await to_thread.run_sync(store.code.learned, report)
    if learned is None:
        return Warned(message=message, policies=policies, nothing=True, tags=[])
    return Warned(message=message, policies=policies, tags=learned[0], partial=learned[1])


@router.post("/prompts", status_code=status.HTTP_204_NO_CONTENT)
async def report_prompt(request: Request, store: Stored) -> None:
    report = await _read(request, PromptReport)
    who = await _who(request, store, report.session, report.host)
    await to_thread.run_sync(store.code.add_prompt, report, who)


class Kept(BaseModel):
    id: str
    address: str
    """Where a person sees it."""


@router.post("/checks")
async def report_check(request: Request, store: Stored) -> Kept:
    """What ``gatehold scan`` found in a whole project."""
    report = await _read(request, ProjectReport)
    row = await to_thread.run_sync(store.code.checked, report)
    settings: Settings = request.app.state.settings
    console = str(settings.console_url).rstrip("/")
    return Kept(id=row.id, address=f"{console}/code?tab=checks&check={row.id}")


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
    capture_points: dict[CapturePoint, datetime] = {}
    """When each last sent something. C1 is Claude Code, C2 the git hooks."""

    @classmethod
    def of(cls, repo: Repo, store: Store) -> "RepoView":
        seen = store.code.seen().get(repo.id, {})
        return cls.model_validate(repo).model_copy(update={"capture_points": seen})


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
    finding_count: int = 0
    top_finding: "TopFinding | None" = None
    """The worst."""


class TopFinding(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    class_code: str
    rule_id: str
    severity: Severity
    explanation: str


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
    ai_note: str | None
    """What the AI reviewer said about these lines."""
    detection_id: str | None = None
    """What it raised, if anything. Cases are opened about that."""


class ReviewView(BaseModel):
    """By the AI reviewer. It advises, and decides nothing."""

    model_config = ConfigDict(from_attributes=True)

    ts: datetime
    model: str
    in_scope: bool | None
    confidence: Confidence | None
    discarded: int
    """Claims that were dropped, because they were not about lines of the change."""
    problem: str | None
    """Why there is no answer."""


class OverrideIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope: OverrideScope = OverrideScope.ONCE
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=1_000)]


class OverrideView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    ts: datetime
    scope: OverrideScope
    reason: str
    actor: str
    rules: list[str]
    used_at: datetime | None


class ChangeDetail(ChangeView):
    hunk_hash: str
    diff_redacted: str
    """Empty once the retention time has passed."""
    task_prompt: str | None
    findings: list[FindingView]
    overrides: list[OverrideView]
    review: ReviewView | None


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
    seen = store.code.seen()
    return [
        RepoView.model_validate(repo).model_copy(update={"capture_points": seen.get(repo.id, {})})
        for repo in store.code.repos()
    ]


class CheckView(BaseModel):
    """One project that was checked as a whole."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    ts: datetime
    repo_id: str
    files: int
    binary: int
    unread_count: int
    serious: int
    other: int


class CheckFinding(BaseModel):
    path: str
    line: int | None
    rule_id: str
    title: str
    why: str
    advice: str
    severity: Severity
    serious: bool


class CheckDetail(CheckView):
    folders: list[str]
    unread: list[str]
    findings: list[CheckFinding]

    @classmethod
    def told(cls, row: ProjectCheck) -> "CheckDetail":
        findings = []
        for one in row.findings:
            # A later version may not have the rule anymore.
            if (rule := ALL.get(one["rule"])) is None:
                continue
            findings.append(
                CheckFinding(
                    path=one["path"],
                    line=one["line"],
                    rule_id=rule.id,
                    title=rule.title,
                    why=one["why"],
                    advice=rule.advice,
                    severity=Severity(rule.severity),
                    serious=rule.action is Action.BLOCK,
                )
            )
        view = CheckView.model_validate(row).model_dump()
        return cls(**view, folders=row.folders, unread=row.unread, findings=findings)


@router.get("/checks")
def list_checks(
    _: Viewer, store: Stored, limit: Annotated[int, Query(ge=1, le=500)] = 100
) -> list[CheckView]:
    """Newest first."""
    return [CheckView.model_validate(row) for row in store.code.checks(limit)]


@router.get("/checks/{check_id}")
def get_check(check_id: str, _: Viewer, store: Stored) -> CheckDetail:
    try:
        return CheckDetail.told(store.code.check(check_id))
    except NotFoundError:
        raise _missing("check") from None


@router.get("/repos/{repo_id}")
def get_repo(repo_id: str, _: Viewer, store: Stored) -> RepoView:
    try:
        return RepoView.of(store.code.repo(repo_id), store)
    except NotFoundError:
        raise _missing("repository") from None


@router.patch("/repos/{repo_id}", dependencies=[StepUp])
async def set_mode(repo_id: str, change: ModeChange, principal: Admin, store: Stored) -> RepoView:
    def apply() -> Repo:
        return store.code.set_mode(repo_id, change.mode, actor=principal.actor)

    try:
        return RepoView.of(await to_thread.run_sync(apply), store)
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
    commit_sha: Annotated[str | None, Query(pattern="^[0-9a-fA-F]{4,64}$")] = None,
    capture_point: CapturePoint | None = None,
    decision: CodeDecision | None = None,
    zone: Zone | None = None,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    after_injection: bool = False,
    overridden: bool = False,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[ChangeView]:
    """Newest first. ``after_injection``: from sessions in which the agent read injected
    instructions. ``overridden``: what a person let happen although it was blocked."""
    found: list[CodeChange] = store.code.changes(
        limit=limit,
        offset=offset,
        zone=zone.value if zone else None,
        since=since,
        until=until,
        after_injection=after_injection,
        overridden=overridden,
        repo_id=repo_id,
        agent_id=agent_id,
        session_id=session_id,
        commit_sha=commit_sha,
        capture_point=capture_point,
        decision=decision,
    )
    summaries = store.code.summaries([row.id for row in found])
    views = []
    for row in found:
        view = ChangeView.model_validate(row)
        if row.id in summaries:
            count, worst = summaries[row.id]
            view.finding_count, view.top_finding = count, TopFinding.model_validate(worst)
        views.append(view)
    return views


class CodeOverview(BaseModel):
    """For the last 24 hours, except ``classes``, which is for 7 days."""

    since: datetime
    changes: int
    blocked: int
    waiting: int
    """For a person now."""
    overridden: int
    classes: dict[str, int]
    """Findings by class."""


@router.get("/overview")
def get_overview(_: Viewer, store: Stored) -> CodeOverview:
    since = now() - timedelta(hours=24)
    return CodeOverview(since=since, **store.code.overview(since))


@router.get("/ledger")
def export_ledger(
    _: Analyst,
    store: Stored,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    repo_id: str | None = None,
    agent_id: str | None = None,
    session_id: str | None = None,
    commit_sha: Annotated[str | None, Query(pattern="^[0-9a-fA-F]{4,64}$")] = None,
    decision: CodeDecision | None = None,
    after_injection: bool = False,
    overridden: bool = False,
) -> StreamingResponse:
    """The same changes as JSON Lines, newest first, with findings and who approved. No code."""
    # What is recorded meanwhile would move the pages.
    end = min(until, now()) if until else now()

    def lines() -> Iterator[str]:
        offset = 0
        while rows := store.code.changes(
            limit=LEDGER_PAGE,
            offset=offset,
            since=since,
            until=end,
            after_injection=after_injection,
            overridden=overridden,
            repo_id=repo_id,
            agent_id=agent_id,
            session_id=session_id,
            commit_sha=commit_sha,
            decision=decision,
        ):
            for record in store.code.ledger(rows):
                yield to_json(record) + "\n"
            offset += len(rows)

    name = f"gatehold-code-changes-{end.date().isoformat()}.jsonl"
    return StreamingResponse(
        lines(),
        media_type="application/x-ndjson",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


@router.get("/changes/{key}")
def get_change(key: str, _: Viewer, store: Stored) -> ChangeDetail:
    """By id, or by a reference such as CG-7KQ2M9XA."""
    try:
        change, findings, task = store.code.change(key)
    except NotFoundError:
        raise _missing("change") from None
    review = store.code.review_of(change)
    raised = store.code.detections_of([one.id for one in findings])
    return ChangeDetail(
        **ChangeView.model_validate(change).model_dump(),
        hunk_hash=change.hunk_hash,
        diff_redacted=change.diff_redacted,
        task_prompt=task.prompt_redacted if task else None,
        findings=[
            FindingView.model_validate(finding).model_copy(
                update={"detection_id": raised[finding.id].id if finding.id in raised else None}
            )
            for finding in findings
        ],
        overrides=[OverrideView.model_validate(one) for one in store.code.overrides(change.id)],
        review=ReviewView.model_validate(review) if review else None,
    )


@router.post("/changes/{key}/override", dependencies=[StepUp])
async def override(key: str, given: OverrideIn, principal: Analyst, store: Stored) -> OverrideView:
    """Lets a change that was blocked happen, when it is tried again. Exceptions that last are for
    administrators."""
    if given.scope is OverrideScope.ALWAYS and principal.role is not Role.ADMIN:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Only an administrator can make a lasting exception."
        )
    try:
        _, made = await to_thread.run_sync(
            lambda: store.code.override(key, given.scope, given.reason, actor=principal.actor)
        )
    except NotFoundError:
        raise _missing("change") from None
    except StillWaitingError:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "It waits for an approval. Decide it there."
        ) from None
    except NotStoppedError:
        raise HTTPException(status.HTTP_409_CONFLICT, "Nothing was blocked here.") from None
    return OverrideView.model_validate(made)


class CodeSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    package_checks: bool
    """Whether npm, PyPI and osv.dev are asked about new packages. They learn the name."""
    private_packages: list[Entry] = Field(default=[], max_length=1_000)
    """Patterns such as @acme/*. Nobody is asked about those."""


class ReviewerView(BaseModel):
    enabled: bool
    """Whether the AI provider gets what agents change, without secrets, to review it."""
    ready: bool
    """Whether there is an AI analyst that it can use."""
    today: int
    """Requests in the last 24 hours."""
    most_a_day: int


class ReviewerChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool


def _settings(store: Store) -> CodeSettings:
    options = store.options
    return CodeSettings(
        package_checks=options.package_checks, private_packages=options.private_packages
    )


@router.get("/settings")
def get_settings(_: Viewer, store: Stored) -> CodeSettings:
    return _settings(store)


@router.put("/settings", dependencies=[StepUp])
async def set_settings(given: CodeSettings, principal: Admin, store: Stored) -> CodeSettings:
    def apply() -> None:
        store.options.set_packages(
            checks=given.package_checks, private=given.private_packages, actor=principal.actor
        )

    await to_thread.run_sync(apply)
    return _settings(store)


def _reviewer(request: Request, store: Store) -> ReviewerView:
    analyst: AnalystService = request.app.state.analyst
    try:
        analyst.settings()
        ready = True
    except OffError:
        ready = False
    return ReviewerView(
        enabled=store.options.reviews_since is not None,
        ready=ready,
        today=store.reviews.today(),
        most_a_day=MOST_A_DAY,
    )


@router.get("/reviewer")
def get_reviewer(_: Viewer, request: Request, store: Stored) -> ReviewerView:
    return _reviewer(request, store)


@router.put("/reviewer", dependencies=[StepUp])
def set_reviewer(
    given: ReviewerChange, principal: Admin, request: Request, store: Stored
) -> ReviewerView:
    """Only what is changed from then on is sent."""
    if given.enabled:
        analyst: AnalystService = request.app.state.analyst
        try:
            analyst.settings()
        except OffError as error:
            raise HTTPException(status.HTTP_409_CONFLICT, str(error)) from None
    store.options.set_reviews(given.enabled, actor=principal.actor)
    return _reviewer(request, store)
