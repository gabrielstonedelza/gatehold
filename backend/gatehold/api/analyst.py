"""The optional AI analyst. Without a key, all that is here says that there is none."""

from typing import Annotated, Any, NoReturn

from anyio import to_thread
from fastapi import APIRouter, HTTPException, Request, status
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_serializer,
)

from gatehold.analyst import profile as profiles
from gatehold.analyst import question
from gatehold.analyst.analyst import Analyst as Service
from gatehold.analyst.analyst import GoneError, OffError, Task
from gatehold.analyst.cited import LABEL, Citation, cite
from gatehold.analyst.providers import ADDRESSES, ProviderError
from gatehold.api.auth import Admin, Analyst, StepUp, Viewer
from gatehold.exporters.model import Secret
from gatehold.local import LOCKED
from gatehold.policy.profile import Rule
from gatehold.store.analyst import AnalystPlan
from gatehold.store.exporters import InvalidError
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import Provider
from gatehold.store.store import Store
from gatehold.store.vault import NoKeyError, WrongKeyError

router = APIRouter(prefix="/analyst")


class AnalystView(BaseModel):
    """Never contains the key."""

    configured: bool
    """Whether there is a key."""
    enabled: bool
    provider: Provider | None = None
    model: str | None = None
    include_content: bool = False
    address: str | None = None
    """Where requests go."""
    locked: bool
    """Whether this server keeps everything on this computer, and the provider is not on it."""


class AnalystChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Provider
    model: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$")]
    key: Secret | None = None
    """Left out to keep the one that is stored."""
    enabled: bool
    include_content: bool


def _not_blank(text: str) -> str:
    if not text.strip():
        raise ValueError("must not be empty")
    return text.strip()


class Wanted(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task: Task
    about: Annotated[str, StringConstraints(max_length=1000), AfterValidator(_not_blank)]
    """The id of the case, detection or agent, or the question."""
    days: Annotated[int, Field(ge=7, le=30)] = 14
    """For a profile: how many days of the agent's calls to draft it from."""


class Preview(BaseModel):
    """Exactly what will be sent, apart from the key."""

    id: str
    url: str
    body: dict[str, Any]


class Send(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: Annotated[str, StringConstraints(max_length=100)]
    """Of a preview."""


class Reply(BaseModel):
    task: Task
    model: str
    text: str | None = None
    """For summaries and explanations: only claims that cite evidence, each followed by
    ``[detection:<id>]`` or ``[event:<id>]``."""
    citations: list[Citation] = []
    dropped: int = 0
    """Claims left out because they cited no evidence."""
    result: question.Result | None = None
    """For a question that can be answered. Each row is the evidence for itself."""
    draft: list[profiles.Drafted] | None = None
    """For a profile: the rules drafted, each with why. Nothing is applied."""
    suggestion: list[Rule] | None = None
    """For a profile: what learning mode suggests without AI, to compare the draft with."""
    label: str = LABEL

    @field_serializer("suggestion")
    def _suggestion(self, rules: list[Rule] | None) -> list[dict[str, Any]] | None:
        # As profiles are written: a rule refuses fields that are given as null.
        if rules is None:
            return None
        return [rule.model_dump(mode="json", exclude_none=True) for rule in rules]


def _conflict(error: Exception) -> NoReturn:
    raise HTTPException(status.HTTP_409_CONFLICT, str(error)) from None


def _view(request: Request) -> AnalystView:
    store: Store = request.app.state.store
    settings = store.analyst.get()
    analyst: Service = request.app.state.analyst
    if settings is None:
        return AnalystView(configured=False, enabled=False, locked=analyst.locked)
    gateway = request.app.state.settings.analyst_url
    return AnalystView(
        configured=True,
        enabled=settings.enabled and not analyst.locked,
        locked=analyst.locked,
        provider=settings.provider,
        model=settings.model,
        include_content=settings.include_content,
        address=str(gateway).rstrip("/") if gateway else ADDRESSES[settings.provider],
    )


@router.get("")
def get_analyst(_: Viewer, request: Request) -> AnalystView:
    return _view(request)


@router.put("", dependencies=[StepUp])
def configure_analyst(change: AnalystChange, principal: Admin, request: Request) -> AnalystView:
    store: Store = request.app.state.store
    analyst: Service = request.app.state.analyst
    if change.enabled and analyst.locked:
        raise HTTPException(status.HTTP_409_CONFLICT, LOCKED)
    plan = AnalystPlan(
        provider=change.provider,
        model=change.model,
        key=change.key,
        enabled=change.enabled,
        include_content=change.include_content,
    )
    try:
        store.analyst.configure(plan, actor=principal.actor)
    except NoKeyError as error:
        _conflict(error)
    except InvalidError as error:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(error)) from None
    return _view(request)


@router.delete("", dependencies=[StepUp])
def remove_analyst(principal: Admin, request: Request) -> AnalystView:
    """Delete the key and the settings."""
    store: Store = request.app.state.store
    store.analyst.remove(actor=principal.actor)
    # Whoever adds a key later decides about code again.
    store.options.set_reviews(False, actor=principal.actor)
    return _view(request)


@router.post("/preview")
def preview(wanted: Wanted, principal: Analyst, request: Request) -> Preview:
    """Prepare a request. Nothing is sent yet."""
    analyst: Service = request.app.state.analyst
    try:
        prepared = analyst.prepare(
            wanted.task, wanted.about, actor=principal.actor, days=wanted.days
        )
    except OffError as error:
        _conflict(error)
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    return Preview(id=prepared.id, url=prepared.url, body=prepared.body)


@router.post("/send")
async def send(wanted: Send, principal: Analyst, request: Request) -> Reply:
    """Send a request that was previewed. The summary of a case is stored with it."""
    analyst: Service = request.app.state.analyst
    store: Store = request.app.state.store
    try:
        prepared, answer = await analyst.send(wanted.id, actor=principal.actor)
    except (OffError, GoneError, WrongKeyError) as error:
        _conflict(error)
    except ProviderError as error:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(error)) from None

    if prepared.task is Task.ASK:
        try:
            query = question.parse(answer.text)
            if not query.answerable:
                return Reply(task=prepared.task, model=answer.model, text=query.reason or "No.")
            result = await to_thread.run_sync(question.run, store.database, store.events, query)
        except question.BadQueryError as error:
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(error)) from None
        return Reply(task=prepared.task, model=answer.model, result=result)

    if prepared.task is Task.SUGGEST_PROFILE:
        agent_id = prepared.target.removeprefix("agent:")
        try:
            drafted = profiles.parse(answer.text, store.profiles.scopes)
        except ValueError as error:
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(error)) from None
        return Reply(
            task=prepared.task,
            model=answer.model,
            draft=drafted.rules,
            dropped=drafted.dropped,
            suggestion=await to_thread.run_sync(store.profiles.suggest, agent_id),
        )

    cited = cite(answer.text, prepared.refs)
    if prepared.task is Task.SUMMARIZE_CASE:
        case_id = prepared.target.removeprefix("case:")
        await to_thread.run_sync(store.cases.set_ai_summary, case_id, cited.text, answer.model)
    return Reply(
        task=prepared.task,
        model=answer.model,
        text=cited.text,
        citations=cited.citations,
        dropped=cited.dropped,
    )
