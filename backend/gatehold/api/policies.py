"""Policy endpoints. Policies are sent as YAML, of which JSON is a part."""

import hashlib
import time
from datetime import datetime, timedelta
from typing import Annotated

import anyio
from anyio import to_thread
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, StringConstraints

from gatehold.api.auth import Admin, Analyst, StepUp, Viewer, check_bearer, check_step_up
from gatehold.api.body import read_body
from gatehold.config import Settings
from gatehold.events import PolicyMode
from gatehold.policy.lost import LostNotes, clear_notes, lost_notes
from gatehold.policy.model import Policy, PolicyError, parse
from gatehold.policy.replay import TestResult, test_policies
from gatehold.policy.store import TRIAL, FromFileError, NoTrialError, Policies, UntestedError
from gatehold.store.coverage import AgentCoverage
from gatehold.store.coverage import Coverage as Heard
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import now
from gatehold.store.store import Store

router = APIRouter(prefix="/policies")

MAX_BODY_BYTES = 1_000_000


class PolicyView(BaseModel):
    policy: Policy
    from_file: bool
    """Such a policy can only be changed in its file."""
    tested: bool
    """Whether it was tried out on recorded calls as it is now."""


class Coverage(BaseModel):
    """Where policies apply that depend on what was read before."""

    everywhere: bool
    """Whether everything that is connected now is covered in full."""
    agents: list[AgentCoverage]
    strange_tools: list[str]
    """Of Claude Code. Nobody knows whether they send anything, so they count as if they might."""


class Trial(BaseModel):
    """What a policy found while it watched. Made of what really happened, also by tools of which
    there are no recorded calls."""

    since: datetime | None
    """When it began to watch as it is now. Missing if it does not."""
    ready: bool
    """Whether it watched for long enough to be enforced."""
    asked: int = 0
    """Calls that it would have held or blocked."""
    asked_per_day: float = 0


class PolicyList(BaseModel):
    mode: PolicyMode
    """``enforce`` if any policy can block calls."""
    problem: str | None
    """Why the policy files as they are now are not in force."""
    policies: list[PolicyView]
    outdated: list[str] | None = None
    """Servers whose running ``gatehold wrap`` is too old for a policy that looks back. The agent
    has to be restarted."""
    coverage: Coverage | None = None
    """Missing if no policy looks back."""
    unclear_remotes: list[str] | None = None
    """Entries of ``internal_remotes`` in the catalog that name no address, and match nothing."""


class PrivateRepository(BaseModel):
    address: str
    until: datetime
    """Then somebody has to say again that it is private."""


class RepositoryChange(BaseModel):
    address: Annotated[str, StringConstraints(min_length=1, max_length=500)]
    private: bool = True


def _policies(request: Request) -> Policies:
    store: Store = request.app.state.store
    return store.policies


Stored = Annotated[Policies, Depends(_policies)]


async def _read(request: Request) -> list[Policy]:
    try:
        return parse(await read_body(request, MAX_BODY_BYTES))
    except PolicyError as error:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(error)) from None


Given = Annotated[list[Policy], Depends(_read)]


def _view(policies: Policies, policy: Policy) -> PolicyView:
    return PolicyView(
        policy=policy,
        from_file=policy.name in policies.names_from_files(),
        tested=bool(policies.tested([policy])),
    )


WAIT_STEP = 0.1


@router.get("/snapshot")
async def get_snapshot(
    server_id: str,
    request: Request,
    policies: Stored,
    wait: Annotated[float, Query(ge=0, le=30)] = 0,
    understands: str = "",
) -> Response:
    """What a ``gatehold wrap`` process needs to decide about calls to its server.

    With ``wait``, an unchanged snapshot is answered only once it changes, or after that many
    seconds: wrappers learn of a kill switch within moments, without asking all the time. Waiting
    takes no thread, so that many wrappers can wait at once.

    A wrapper from before 0.5 does not know policies that look back, and would reject everything
    because of one. It gets the others, and people are told to restart it."""
    check_bearer(request, request.app.state.ingest_token)
    old = "chain" not in understands.split(",")
    policies.heard_from(server_id, old=old)
    if not old:
        request.app.state.coverage.wrapper(request.headers.get("x-gatehold-wrapper"))
    deadline = time.monotonic() + wait
    while True:
        version = policies.version
        snapshot = await to_thread.run_sync(policies.snapshot, server_id)
        if old and snapshot.chained:
            simple = [policy for policy in snapshot.policies if not policy.chained]
            snapshot = snapshot.model_copy(update={"policies": simple})
        content = snapshot.model_dump_json(exclude_none=True).encode()
        etag = f'"{hashlib.sha256(content).hexdigest()}"'
        if request.headers.get("if-none-match") != etag:
            return Response(content, media_type="application/json", headers={"ETag": etag})
        while policies.version == version and time.monotonic() < deadline:
            if await request.is_disconnected():
                return Response(status_code=status.HTTP_304_NOT_MODIFIED)
            await anyio.sleep(WAIT_STEP)
        if policies.version == version:
            return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})


@router.get("", response_model_exclude_none=True)
def list_policies(_: Viewer, policies: Stored, request: Request) -> PolicyList:
    found = policies.all()
    coverage: Heard = request.app.state.coverage
    chained = any(p.chained for p in found)
    agents = coverage.agents() if chained else []
    outdated = policies.outdated() if chained else []
    return PolicyList(
        mode=PolicyMode.ENFORCE if policies.enforcing() else PolicyMode.MONITOR,
        problem=policies.problem,
        policies=[_view(policies, policy) for policy in found],
        outdated=outdated or None,
        coverage=Coverage(
            everywhere=not outdated and all(one.covered for one in agents),
            agents=agents,
            strange_tools=coverage.strange_tools(),
        )
        if chained
        else None,
        unclear_remotes=request.app.state.analyzer.catalog.unclear_remotes or None,
    )


@router.get("/repositories")
def list_repositories(_: Viewer, request: Request) -> list[PrivateRepository]:
    """The repositories to which a push is no send, also those whose time is over."""
    store: Store = request.app.state.store
    return [
        PrivateRepository(address=address, until=until)
        for address, until in store.options.listed_repositories.items()
    ]


@router.put("/repositories")
def set_repository(
    change: RepositoryChange, principal: Admin, request: Request
) -> list[PrivateRepository]:
    """Say that a repository belongs to you and is private, or take that back.

    Policies with ``sends`` then let pushes and pull requests to it through, so this needs
    step-up. Nobody checks it: asking the code host would tell others its name."""
    if change.private:
        check_step_up(request, principal)
    store: Store = request.app.state.store
    try:
        store.options.set_private_repository(change.address, change.private, actor=principal.actor)
    except ValueError as error:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(error)) from None
    return list_repositories(principal, request)


@router.get("/notes")
def list_lost_notes(_: Viewer, request: Request) -> list[LostNotes]:
    """Windows on this computer whose notes were changed, or cut off by a full disk."""
    settings: Settings = request.app.state.settings
    return lost_notes(settings.windows_dir, request.app.state.ingest_token.encode())


@router.post("/notes/{name}/clear", status_code=status.HTTP_204_NO_CONTENT, dependencies=[StepUp])
def clear_lost_notes(name: str, principal: Admin, request: Request) -> None:
    """Say that you looked at it: what is missing no longer counts as something sensitive."""
    settings: Settings = request.app.state.settings
    key = request.app.state.ingest_token.encode()
    if not any(one.id == name for one in lost_notes(settings.windows_dir, key)):
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    store: Store = request.app.state.store
    # Written down first: a clearance that nobody can find is worse than one that failed.
    store.note(principal.actor, "notes.clear", f"window:{name}")
    if not clear_notes(settings.windows_dir, key, name):
        raise HTTPException(status.HTTP_409_CONFLICT, "They changed again meanwhile. Try again.")


@router.get("/{name}/trial")
def get_trial(name: str, _: Viewer, policies: Stored, request: Request) -> Trial:
    """What a policy that looks back found since it watches."""
    found = policies.all()
    policy = next((one for one in found if one.name == name), None)
    if policy is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    since = policies.watched_since(policy)
    if since is None:
        return Trial(since=None, ready=not policies.needs_trial(policy))
    store: Store = request.app.state.store

    def tagged(tag: str) -> int:
        return store.events.query_calls(limit=1, since=since, tag=f"policy:{tag}").total

    # A tag is looked up by how it begins, and a name can begin with another.
    longer = {one.name for one in found if one.name.startswith(name) and one.name != name}
    shortest = {
        one for one in longer if not any(one != two and one.startswith(two) for two in longer)
    }
    asked = tagged(name) - sum(map(tagged, shortest)) + store.code.held_by(name, since)
    days = max(1.0, (now() - since) / timedelta(days=1))
    return Trial(
        since=since,
        ready=not policies.needs_trial(policy) or now() - since >= TRIAL,
        asked=max(0, asked),
        asked_per_day=round(max(0, asked) / days, 1),
    )


@router.post("/validate", response_model_exclude_none=True)
def validate(_: Viewer, given: Given) -> list[Policy]:
    """Check policies without storing or testing them."""
    return given


@router.post("/test")
async def try_policies(
    principal: Analyst,
    given: Given,
    policies: Stored,
    request: Request,
    session_id: str | None = None,
    days: Annotated[int, Query(ge=1, le=365)] = 7,
) -> TestResult:
    """Show what the given policies, or the stored ones if none are given, would have done to
    recorded calls: those of one session, or of the last days."""
    store: Store = request.app.state.store

    def run() -> TestResult:
        tried = given or policies.all()
        since = None if session_id else now() - timedelta(days=days)
        result = test_policies(
            store, request.app.state.analyzer, tried, session_id=session_id, since=since
        )
        if session_id and not result.calls:
            raise NotFoundError
        policies.mark_tested(tried, actor=principal.actor)
        return result

    try:
        return await to_thread.run_sync(run)
    except NotFoundError:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, "No tool calls are recorded for this session."
        ) from None


@router.put("/{name}", response_model_exclude_none=True)
def set_policy(
    name: str,
    principal: Admin,
    given: Given,
    policies: Stored,
    request: Request,
    allow_untested: bool = False,
) -> PolicyView:
    """Create or replace a policy. Making one enforced needs step-up."""
    if len(given) != 1 or given[0].name != name:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"Send one policy, with the name {name!r}."
        )
    if given[0].mode is PolicyMode.ENFORCE:
        current = next((one for one in policies.all() if one.name == name), None)
        if current is None or current.mode is not PolicyMode.ENFORCE:
            check_step_up(request, principal)
    try:
        policies.put(given[0], untested=allow_untested, actor=principal.actor)
    except FromFileError:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "This policy is defined in a file. Change it there."
        ) from None
    except NoTrialError:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Let this policy watch for a day first, in monitor mode. Then you see how often it "
            "would have asked. To skip that, add allow_untested=true.",
        ) from None
    except UntestedError:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Test this policy on recorded calls before it blocks any: POST /api/policies/test. "
            "To skip that, add allow_untested=true.",
        ) from None
    return _view(policies, given[0])


@router.delete("/{name}", status_code=status.HTTP_204_NO_CONTENT)
def delete_policy(name: str, principal: Admin, policies: Stored) -> None:
    try:
        policies.delete(name, actor=principal.actor)
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    except FromFileError:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "This policy is defined in a file. Remove it there."
        ) from None
