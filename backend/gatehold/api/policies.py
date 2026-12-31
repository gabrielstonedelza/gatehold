"""Policy endpoints. Policies are sent as YAML, of which JSON is a part."""

import hashlib
import time
from datetime import timedelta
from typing import Annotated

import anyio
from anyio import to_thread
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel

from gatehold.api.auth import Admin, Analyst, Viewer, check_bearer, check_step_up
from gatehold.api.body import read_body
from gatehold.events import PolicyMode
from gatehold.policy.model import Policy, PolicyError, parse
from gatehold.policy.replay import TestResult, test_policies
from gatehold.policy.store import FromFileError, Policies, UntestedError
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


class PolicyList(BaseModel):
    mode: PolicyMode
    """``enforce`` if any policy can block calls."""
    problem: str | None
    """Why the policy files as they are now are not in force."""
    policies: list[PolicyView]
    outdated: list[str] | None = None
    """Servers whose running ``gatehold wrap`` is too old for a policy that looks back. The agent
    has to be restarted."""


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
def list_policies(_: Viewer, policies: Stored) -> PolicyList:
    found = policies.all()
    return PolicyList(
        mode=PolicyMode.ENFORCE if policies.enforcing() else PolicyMode.MONITOR,
        problem=policies.problem,
        policies=[_view(policies, policy) for policy in found],
        outdated=(policies.outdated() or None) if any(p.chained for p in found) else None,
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
