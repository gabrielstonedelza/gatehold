"""What each agent may do, and who answers for it: profiles (addendum 01, A1), the register (A7),
and the tool approval mode (A2)."""

import hashlib
from datetime import datetime, timedelta
from typing import Annotated

from anyio import to_thread
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field, ValidationError
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.api.auth import Admin, Analyst, Viewer, check_step_up
from gatehold.api.body import read_body
from gatehold.api.inventory import Db
from gatehold.control import ProfileMode, QuarantineSetting, RiskLevel, ToolApprovalMode
from gatehold.policy.profile import (
    Profile,
    ProfileError,
    Rule,
    dump_profile,
    explain,
    parse_profile,
)
from gatehold.policy.profiles import FROM_FILE, FromFileError
from gatehold.policy.replay import ProfileResult, test_profile
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import Agent, AgentRegister, McpServer, Session, User, now
from gatehold.store.register import OwnerError
from gatehold.store.store import Store

router = APIRouter()

WINDOWS_FOR = timedelta(hours=24)
MOST_SESSIONS = 1000


class Window(BaseModel):
    """One running copy of an agent, such as a window of Claude Code. It talks to each of its
    servers in a session of its own."""

    id: str
    agent_id: str
    name: str
    workspace: str | None
    """The name of the folder it works in, where known."""
    sessions: list[str]
    last_seen: datetime
    open: bool


@router.get("/windows")
def list_windows(_: Viewer, db: Db) -> list[Window]:
    """The copies of agents seen in the last 24 hours, open ones first, then the latest first.
    Only for telling them apart: policies, profiles and approvals are for the agent."""
    found: dict[str, Window] = {}
    for session, name in db.exec(
        select(Session, Agent.name)
        .join(Agent, col(Agent.id) == Session.agent_id)
        .where(col(Session.last_seen) >= now() - WINDOWS_FOR)
        .order_by(col(Session.last_seen).desc())
        .limit(MOST_SESSIONS)
    ):
        assert session.last_seen is not None  # noqa: S101 (narrows the type)
        window_id = session.agent_id
        if session.client:
            window_id += f".{hashlib.sha256(session.client.encode()).hexdigest()[:8]}"
        window = found.setdefault(
            window_id,
            Window(
                id=window_id,
                agent_id=session.agent_id,
                name=name,
                workspace=None,
                sessions=[],
                last_seen=session.last_seen,
                open=False,
            ),
        )
        window.sessions.append(session.id)
        window.workspace = window.workspace or session.workspace
        window.open = window.open or session.ended_at is None
    return sorted(found.values(), key=lambda window: not window.open)


MAX_BODY_BYTES = 1_000_000


def _store(request: Request) -> Store:
    store: Store = request.app.state.store
    return store


Stored = Annotated[Store, Depends(_store)]


class ProfileView(BaseModel):
    agent_id: str
    mode: ProfileMode
    version: int
    updated_at: datetime
    from_file: bool
    """Such a profile can only be changed in its file."""
    replayed: bool
    """Whether its rules were tried on recorded calls as they are now."""
    template_id: str | None = None
    """The template that its rules started from (addendum 01, A14)."""
    rules: list[Rule]


class ProfileChange(BaseModel):
    mode: ProfileMode
    rules: list[Rule] = Field(default_factory=list, max_length=500)


def _view(store: Store, agent_id: str) -> ProfileView:
    try:
        row, profile = store.profiles.get(agent_id)
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    return ProfileView(
        agent_id=agent_id,
        mode=row.mode,
        version=row.version,
        updated_at=row.updated_at,
        from_file=row.created_by == FROM_FILE,
        replayed=store.profiles.replayed(profile),
        template_id=row.template_id,
        rules=profile.rules,
    )


@router.get("/agents/{agent_id}/profile", response_model_exclude_none=True)
def get_profile(agent_id: str, _: Viewer, store: Stored) -> ProfileView:
    return _view(store, agent_id)


@router.get("/agents/{agent_id}/profile.yaml")
def get_profile_yaml(agent_id: str, _: Viewer, store: Stored) -> Response:
    """For a file under version control, which ``GATEHOLD_PROFILES`` can load."""
    try:
        profile = store.profiles.get(agent_id)[1]
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    with DbSession(store.database) as db:
        agent = db.get(Agent, agent_id)
    name = agent.name if agent else agent_id
    return Response(dump_profile(profile, name), media_type="application/yaml")


def _save(
    agent_id: str, profile: Profile, principal: Admin, store: Store, request: Request
) -> ProfileView:
    try:
        store.profiles.check(profile)
        current = store.profiles.get(agent_id)[1]
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    except ProfileError as error:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(error)) from None
    if profile.mode is ProfileMode.ENFORCE and current.mode is not ProfileMode.ENFORCE:
        check_step_up(request, principal)
    if profile.mode is ProfileMode.ENFORCE and not store.profiles.replayed(profile):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Try these rules on the agent's recorded calls before they block any: "
            f"POST /api/agents/{agent_id}/profile/replay.",
        )
    try:
        store.profiles.put(agent_id, profile, actor=principal.actor)
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    except FromFileError:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "This profile is defined in a file. Change it there."
        ) from None
    return _view(store, agent_id)


@router.put("/agents/{agent_id}/profile", response_model_exclude_none=True)
def set_profile(
    agent_id: str, change: ProfileChange, principal: Admin, store: Stored, request: Request
) -> ProfileView:
    """Replace the agent's profile. Enforcing it needs step-up, and a replay of these rules."""
    try:
        profile = Profile(mode=change.mode, rules=change.rules)
    except ValidationError as error:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, explain(error)) from None
    return _save(agent_id, profile, principal, store, request)


@router.put("/agents/{agent_id}/profile.yaml", response_model_exclude_none=True)
async def set_profile_yaml(
    agent_id: str, principal: Admin, store: Stored, request: Request
) -> ProfileView:
    try:
        profile = parse_profile(await read_body(request, MAX_BODY_BYTES))
    except ProfileError as error:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(error)) from None
    return await to_thread.run_sync(_save, agent_id, profile, principal, store, request)


class Replay(BaseModel):
    rules: list[Rule] | None = Field(default=None, max_length=500)
    """To try. The stored rules if not given."""


@router.post("/agents/{agent_id}/profile/replay")
async def replay_profile(
    agent_id: str,
    principal: Analyst,
    store: Stored,
    request: Request,
    given: Replay | None = None,
    days: Annotated[int, Query(ge=1, le=90)] = 7,
) -> ProfileResult:
    """What enforcing the rules would have done to the agent's calls in the last days."""

    def run() -> ProfileResult:
        try:
            stored = store.profiles.get(agent_id)[1]
        except NotFoundError:
            raise HTTPException(status.HTTP_404_NOT_FOUND) from None
        try:
            profile = (
                Profile(mode=ProfileMode.ENFORCE, rules=given.rules)
                if given and given.rules is not None
                else stored
            )
            store.profiles.check(profile)
        except ValidationError as error:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, explain(error)) from None
        except ProfileError as error:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(error)) from None
        result = test_profile(
            store,
            request.app.state.analyzer,
            agent_id,
            profile,
            store.profiles.scopes,
            since=now() - timedelta(days=days),
        )
        store.profiles.mark_replayed(
            agent_id,
            profile,
            actor=principal.actor,
            calls=result.calls,
            denied=result.denied,
            approval=result.approval,
        )
        return result

    return await to_thread.run_sync(run)


@router.get("/agents/{agent_id}/profile/suggestions", response_model_exclude_none=True)
def suggest_rules(agent_id: str, _: Viewer, store: Stored) -> list[Rule]:
    """Allow rules for what the agent has done so far, as learning mode saw it."""
    return store.profiles.suggest(agent_id)


# --- The register


class RegisterView(BaseModel):
    agent_id: str
    owner_user_id: str | None
    owner_email: str | None
    purpose: str
    business_unit: str
    risk_level: RiskLevel | None
    data_categories: list[str]
    review_due_at: datetime | None
    last_reviewed_at: datetime | None
    needs_owner: bool
    review_overdue: bool


class RegisterChange(BaseModel):
    owner_user_id: str | None = None
    purpose: str = Field(default="", max_length=2000)
    business_unit: str = Field(default="", max_length=200)
    risk_level: RiskLevel | None = None
    data_categories: list[Annotated[str, Field(min_length=1, max_length=100)]] = Field(
        default_factory=list, max_length=50
    )
    review_due_at: datetime | None = None
    """Set from the risk level if not given."""


def register_view(entry: AgentRegister, owner: User | None) -> RegisterView:
    return RegisterView(
        **entry.model_dump(exclude={"agent_id"}),
        agent_id=entry.agent_id,
        owner_email=owner.email if owner else None,
        needs_owner=owner is None or not owner.active,
        review_overdue=entry.review_due_at is not None and entry.review_due_at < now(),
    )


def _register(store: Store, agent_id: str) -> RegisterView:
    try:
        return register_view(*store.register.get(agent_id))
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None


@router.get("/agents/{agent_id}/register")
def get_register(agent_id: str, _: Viewer, store: Stored) -> RegisterView:
    return _register(store, agent_id)


@router.put("/agents/{agent_id}/register")
def set_register(
    agent_id: str, change: RegisterChange, principal: Admin, store: Stored
) -> RegisterView:
    try:
        store.register.set(agent_id, change.model_dump(), actor=principal.actor)
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    except OwnerError:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "The owner must be an active account."
        ) from None
    return _register(store, agent_id)


@router.post("/agents/{agent_id}/register/reviewed")
def mark_reviewed(agent_id: str, principal: Admin, store: Stored) -> RegisterView:
    """The agent was reviewed today. The next review is due according to its risk."""
    try:
        store.register.reviewed(agent_id, actor=principal.actor)
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    return _register(store, agent_id)


# --- Tool approval mode


class AccessView(BaseModel):
    tool_approval_mode: ToolApprovalMode
    quarantine_action: QuarantineSetting | None = None
    """What happens to tool results with instructions for the agent in them. Unchanged if not
    given."""
    quarantine_servers: dict[str, QuarantineSetting] | None = None
    """Servers that get something else, by server id. Unchanged if not given."""


def _access(store: Store) -> AccessView:
    return AccessView(
        tool_approval_mode=store.options.tool_approval,
        quarantine_action=store.options.quarantine,
        quarantine_servers=store.options.quarantine_servers,
    )


@router.get("/access")
def get_access(_: Viewer, store: Stored) -> AccessView:
    return _access(store)


@router.put("/access")
def set_access(change: AccessView, principal: Admin, store: Stored, request: Request) -> AccessView:
    """Enforcing tool approval needs step-up."""
    current = store.options.tool_approval
    if (
        change.tool_approval_mode is ToolApprovalMode.ENFORCE
        and current is not change.tool_approval_mode
    ):
        check_step_up(request, principal)
    if change.tool_approval_mode is not current:
        store.options.set_tool_approval(change.tool_approval_mode, actor=principal.actor)
    if change.quarantine_action is not None or change.quarantine_servers is not None:
        servers = change.quarantine_servers
        if servers is not None:
            with DbSession(store.database) as db:
                unknown = [key for key in servers if db.get(McpServer, key) is None]
            if unknown:
                raise HTTPException(status.HTTP_404_NOT_FOUND, f"No server {unknown[0]}.")
        store.options.set_quarantine(
            change.quarantine_action or store.options.quarantine,
            store.options.quarantine_servers if servers is None else servers,
            actor=principal.actor,
        )
    return _access(store)
