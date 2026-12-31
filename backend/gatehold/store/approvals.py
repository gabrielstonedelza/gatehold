"""Calls that wait for a person (addendum 01, A3).

A proxy asks; a person approves or denies; the proxy, which waits meanwhile, learns the state.
Nobody deciding in time counts as a denial. An agent that stopped waiting can try the same call
again within ten minutes of the approval. An approval lets one call out, whichever of the two it is.
"""

import threading
from collections.abc import Callable
from datetime import datetime, timedelta

from sqlalchemy import Engine
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.codeguard.names import CodeDecision
from gatehold.control import ApprovalDecision, Effect, RequestState, SwitchScope
from gatehold.events import ApprovalNeed, Asked, EventBatch
from gatehold.policy.profile import Rule
from gatehold.store import audit
from gatehold.store.grants import Grants
from gatehold.store.inventory import Inventory, NotFoundError
from gatehold.store.live import Live
from gatehold.store.models import Agent, ApprovalRequest, CodeChange, McpServer, now
from gatehold.store.outbox import Outbox
from gatehold.store.switches import KillSwitches
from gatehold.store.writer import Writer

RETRY_WINDOW = timedelta(minutes=10)
DEFAULT_TIMEOUT_S = 120
CODE_TIMEOUT_S = 3600
"""The agent does not wait for a change to code, so a person may take longer."""


class DecidedError(Exception):
    """The request was decided already, or ran out of time."""


class NoServerError(ValueError):
    """Only calls to an MCP server can be approved for an hour."""


class BoundError(ValueError):
    """What waits because of what the agent read before can only be approved once. Later calls
    could carry it."""


class Approvals:
    def __init__(
        self,
        database: Engine,
        write: Writer,
        inventory: Inventory,
        switches: KillSwitches,
        outbox: Outbox,
        live: Live,
        *,
        timeout_s: int = DEFAULT_TIMEOUT_S,
        changed: Callable[[], None] = lambda: None,
    ) -> None:
        """``changed`` is called when the inventory learned of a new agent."""
        self._database = database
        self._write = write
        self._inventory = inventory
        self._switches = switches
        self._outbox = outbox
        self._live = live
        self._timeout_s = timeout_s
        self._changed = changed
        self.grants: Grants | None = None
        """Where "approve for an hour" makes a grant."""
        self._states: dict[str, RequestState] = {}
        """Of pending requests, and of those decided while this process ran. Waiting reads this
        many times a second, so it must not need the database. Only this process changes them."""
        self._deadlines: dict[str, datetime] = {}
        """Of pending requests."""
        self._loaded = False
        self._lock = threading.Lock()

    # --- For proxies

    def ask(self, asked: Asked) -> ApprovalRequest:
        """A request for this call: one that allows it already, one that waits for the same call,
        or a new one."""
        info = asked.session
        self.expire_due()
        with self._write() as db:
            if not db.get(Agent, info.agent_id) or not db.get(McpServer, info.server_id):
                # The call can come before the batch that says who is talking.
                self._inventory.record(db, EventBatch(sessions=[info]))
                if self._inventory.new_agents:
                    db.info["new_agent"] = True
            same = (
                select(ApprovalRequest)
                .where(ApprovalRequest.agent_id == info.agent_id)
                .where(ApprovalRequest.server_id == info.server_id)
                .where(ApprovalRequest.tool_name == asked.tool)
                # An approval for one recipient, or for another reason, does not cover this.
                .where(col(ApprovalRequest.bound) == asked.bound)
            )
            for_session = db.exec(
                same.where(ApprovalRequest.session_id == info.session_id)
                .where(ApprovalRequest.state == RequestState.APPROVED)
                .where(col(ApprovalRequest.for_session))
            ).first()
            if for_session is not None:
                return _detached(db, for_session)
            again = db.exec(
                same.where(ApprovalRequest.args_digest == asked.args_digest)
                .where(ApprovalRequest.state == RequestState.APPROVED)
                .where(col(ApprovalRequest.used_at).is_(None))
                .where(col(ApprovalRequest.decided_at) >= now() - RETRY_WINDOW)
            ).first()
            if again is not None:
                again.used_at = now()
                db.add(again)
                return _detached(db, again)
            waiting = db.exec(
                same.where(ApprovalRequest.session_id == info.session_id)
                .where(ApprovalRequest.args_digest == asked.args_digest)
                .where(ApprovalRequest.state == RequestState.PENDING)
            ).first()
            if waiting is not None:
                return _detached(db, waiting)
            request = ApprovalRequest(
                agent_id=info.agent_id,
                session_id=info.session_id,
                server_id=info.server_id,
                tool_name=asked.tool,
                args_redacted=asked.args_redacted,
                args_digest=asked.args_digest,
                reason=asked.reason,
                risk_summary=asked.risk_summary,
                rule_id=asked.rule_id,
                policy=asked.policy,
                timeout_s=asked.timeout_s or self._timeout_s,
                left_out=asked.left_out,
                bound=asked.bound,
                sends_to=list(asked.sends_to),
                earlier=[read.model_dump(mode="json") for read in asked.earlier],
            )
            db.add(request)
            db.flush()
            data = {
                "id": request.id,
                "agent": info.agent_name,
                "server": info.server_name,
                "tool": asked.tool,
                "reason": asked.reason,
                "risk_summary": asked.risk_summary,
                "expires_at": (request.ts + timedelta(seconds=request.timeout_s)).isoformat(),
            }
            self._outbox.add_approval(db, data)
            new_agent = db.info.pop("new_agent", False)
            created = _detached(db, request)
        with self._lock:
            self._states[created.id] = RequestState.PENDING
            self._deadlines[created.id] = created.ts + timedelta(seconds=created.timeout_s)
        self._live.publish([("approval", {**data, "state": RequestState.PENDING.value})])
        if new_agent:
            self._changed()
        return created

    def take(self, request_id: str) -> bool:
        """Before a call that waited goes on: an approval lets one call out, and not also the next
        one that is the same. False if another call was quicker, or nobody approved it."""
        with self._write() as db:
            request = db.get(ApprovalRequest, request_id)
            if request is None or request.state is not RequestState.APPROVED:
                return False
            if request.for_session:
                return True
            if request.used_at is not None:
                return False
            request.used_at = now()
            db.add(request)
            return True

    # --- For Code Guard

    def ask_about_code(
        self,
        db: DbSession,
        change: CodeChange,
        *,
        agent: str,
        repo: str,
        reason: str,
        rule_id: str,
        need: ApprovalNeed | None = None,
        policy: str | None = None,
    ) -> tuple[ApprovalRequest, dict[str, str]]:
        """Inside a change that is going on. ``announce`` both once that is done. ``need`` is what a
        policy says that looks at what the agent read before."""
        assert change.agent_id and change.session_id and change.content_digest  # noqa: S101
        request = ApprovalRequest(
            agent_id=change.agent_id,
            session_id=change.session_id,
            code_change_id=change.id,
            tool_name=change.file_path,
            args_redacted=change.diff_redacted,
            args_digest=change.content_digest,
            reason=reason[:1000],
            rule_id=rule_id,
            timeout_s=CODE_TIMEOUT_S,
            policy=policy,
            bound=need.bound if need else None,
            sends_to=list(need.sends_to) if need else [],
            earlier=[read.model_dump(mode="json") for read in need.earlier] if need else [],
        )
        db.add(request)
        db.flush()
        data = {
            "id": request.id,
            "agent": agent,
            "server": repo,
            "tool": change.file_path,
            "reason": request.reason,
            "risk_summary": "",
            "expires_at": (request.ts + timedelta(seconds=request.timeout_s)).isoformat(),
        }
        self._outbox.add_approval(db, data)
        return _detached(db, request), data

    def announce(self, request: ApprovalRequest, data: dict[str, str]) -> None:
        with self._lock:
            self._states[request.id] = RequestState.PENDING
            self._deadlines[request.id] = request.ts + timedelta(seconds=request.timeout_s)
        self._live.publish([("approval", {**data, "state": RequestState.PENDING.value})])

    def state(self, request_id: str) -> RequestState | None:
        """Cheap enough to ask many times a second. A request that ran out of time is expired."""
        self.expire_due()
        with self._lock:
            known = self._states.get(request_id)
        if known is not None:
            return known
        request = self.get(request_id)
        return request.state if request else None

    # --- For people

    def get(self, request_id: str) -> ApprovalRequest | None:
        self.expire_due()
        with DbSession(self._database) as db:
            request = db.get(ApprovalRequest, request_id)
            if request is not None:
                db.expunge(request)
            return request

    def everyone(
        self, state: RequestState | None = None, limit: int = 200
    ) -> list[ApprovalRequest]:
        """Newest first."""
        self.expire_due()
        query = select(ApprovalRequest).order_by(col(ApprovalRequest.ts).desc()).limit(limit)
        if state is not None:
            query = query.where(ApprovalRequest.state == state)
        with DbSession(self._database) as db:
            found = list(db.exec(query))
            db.expunge_all()
        return found

    def pending(self) -> int:
        self.expire_due()
        with self._lock:
            return sum(state is RequestState.PENDING for state in self._states.values())

    def decide(self, request_id: str, decision: ApprovalDecision, *, actor: str) -> ApprovalRequest:
        self.expire_due()
        with self._write() as db:
            request = db.get(ApprovalRequest, request_id)
            if request is None:
                raise NotFoundError("approval request")
            if request.state is not RequestState.PENDING:
                raise DecidedError(request.state.value)
            approved = decision in (
                ApprovalDecision.APPROVE_ONCE,
                ApprovalDecision.APPROVE_SESSION,
                ApprovalDecision.APPROVE_HOUR,
            )
            if decision is ApprovalDecision.APPROVE_HOUR and self.grants is None:
                raise NotFoundError("grants")
            if decision is ApprovalDecision.APPROVE_HOUR and request.server_id is None:
                raise NoServerError
            lasts = decision in (ApprovalDecision.APPROVE_HOUR, ApprovalDecision.APPROVE_SESSION)
            if lasts and request.bound is not None:
                raise BoundError
            server = db.get(McpServer, request.server_id) if request.server_id else None
            server_name = server.name if server else None
            request.state = RequestState.APPROVED if approved else RequestState.DENIED
            request.for_session = decision is ApprovalDecision.APPROVE_SESSION
            request.decided_by, request.decided_at = actor, now()
            db.add(request)
            if not approved:
                _refused(db, request)
            audit.record(
                db,
                actor,
                "approval.decide",
                f"approval:{request.id}",
                decision=decision.value,
                agent=request.agent_id,
                tool=request.tool_name,
            )
            decided = _detached(db, request)
        if decision is ApprovalDecision.APPROVE_HOUR and self.grants is not None:
            # By id when the name would be read as a pattern.
            name = server_name if server_name and not set("*?[]") & set(server_name) else None
            self.grants.create(
                decided.agent_id,
                Rule(
                    effect=Effect.ALLOW, server=name or decided.server_id, tools=[decided.tool_name]
                ),
                timedelta(hours=1),
                f"Approved for an hour from approval request {decided.id}: {decided.reason}",
                actor=actor,
                approval_request_id=decided.id,
            )
        if decision is ApprovalDecision.DENY_AND_KILL:
            self._switches.engage(
                SwitchScope.SESSION,
                decided.session_id,
                f"A person denied a call to '{decided.tool_name}'.",
                actor=actor,
            )
        self._settled(decided)
        return decided

    def expire_due(self) -> None:
        """Nobody deciding in time is a denial."""
        moment = now()
        with self._lock:
            loaded = self._loaded
        if not loaded:
            with DbSession(self._database) as db:
                waiting = list(
                    db.exec(
                        select(ApprovalRequest).where(ApprovalRequest.state == RequestState.PENDING)
                    )
                )
            with self._lock:
                for request in waiting:
                    self._states.setdefault(request.id, RequestState.PENDING)
                    self._deadlines.setdefault(
                        request.id, request.ts + timedelta(seconds=request.timeout_s)
                    )
                self._loaded = True
        with self._lock:
            due = [request_id for request_id, at in self._deadlines.items() if at <= moment]
        if not due:
            return
        expired = []
        with self._write() as db:
            for request_id in due:
                late = db.get(ApprovalRequest, request_id)
                if late is not None and late.state is RequestState.PENDING:
                    late.state, late.decided_at = RequestState.EXPIRED, moment
                    db.add(late)
                    _refused(db, late)
                    expired.append(_detached(db, late))
        with self._lock:
            for request_id in due:
                self._deadlines.pop(request_id, None)
        for request in expired:
            self._settled(request)

    def _settled(self, request: ApprovalRequest) -> None:
        with self._lock:
            self._states[request.id] = request.state
            self._deadlines.pop(request.id, None)
        self._live.publish([("approval", {"id": request.id, "state": request.state.value})])


def _refused(db: DbSession, request: ApprovalRequest) -> None:
    """A change to code that waited for this will not happen."""
    change = db.get(CodeChange, request.code_change_id) if request.code_change_id else None
    if change is not None and change.decision is CodeDecision.WAITING:
        change.decision = CodeDecision.BLOCKED
        db.add(change)


def _detached(db: DbSession, request: ApprovalRequest) -> ApprovalRequest:
    db.flush()
    db.refresh(request)
    db.expunge(request)
    return request
