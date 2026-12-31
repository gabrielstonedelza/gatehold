"""Decides about messages on their way from an agent to a server, before they are passed on.

Every tool call goes through the same steps (addendum 01, section 3.0), and the first that blocks
decides. Each step's outcome is recorded with the call:

1. Kill switches, and a server that an administrator blocked.
2. Enrollment, which the proxies check before anything reaches this.
4. Tool approval: calls to tools that no administrator approved as they are now.
5. The agent's profile, and the grants that it has for now (A8), which allow beyond it.
6. Policies.
8. Approval: a call that a profile or policy holds for a person. The guard only says so; the
   proxies hold the call (``gatehold.proxy.approval``).
"""

import json
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from functools import partial
from typing import Any, Literal

import structlog
from pydantic import BaseModel

from gatehold.control import (
    CapAction,
    CapScope,
    Effect,
    ProfileMode,
    QuarantineAction,
    SwitchScope,
    ToolApprovalMode,
    ToolApprovalState,
)
from gatehold.engine.analyze import Analysis
from gatehold.events import ApprovalNeed, Decision, Ruling, ServerStatus, client_type, new_id
from gatehold.policy.caps import Cap, Exceeded
from gatehold.policy.model import ALLOWED, Call, Policy, ToolState, agent_names, decide
from gatehold.policy.profile import Profile, Rule
from gatehold.policy.quarantine import quarantine
from gatehold.proxy.conversation import Conversation, definition_hash
from gatehold.proxy.redact import Redactor

log = structlog.get_logger(__name__)

BLOCKED_CODE = -32001
"""In the range that JSON-RPC leaves to implementations."""

OnFailure = Literal["auto", "open", "closed"]

_ENVELOPE = {"jsonrpc", "id", "method", "params", "result", "error"}
_CALL = {"name", "arguments", "_meta"}


MAX_CALLED = 1000
"""Tool calls that wait for a result, per conversation, for quarantine."""


class ToolHashes(BaseModel):
    current: str
    approved: str | None = None
    """Not set, and left out when sent to wrappers, if the tool was never approved."""
    rejected: list[str] = []
    """Definitions that an administrator rejected."""

    def state(self, seen: str | None) -> ToolApprovalState:
        """Of the definition the agent was told, or else the current one."""
        definition = seen or self.current
        if definition == self.approved:
            return ToolApprovalState.APPROVED
        if definition in self.rejected:
            return ToolApprovalState.REJECTED
        return ToolApprovalState.PENDING


class Switch(BaseModel):
    """An engaged kill switch."""

    id: str
    scope: SwitchScope
    target_id: str | None = None
    reason: str = ""

    def stops(self, conversation: Conversation) -> bool:
        match self.scope:
            case SwitchScope.GLOBAL:
                return True
            case SwitchScope.SERVER:
                return self.target_id == conversation.server_id
            case SwitchScope.AGENT:
                return self.target_id == conversation.agent_id
            case SwitchScope.SESSION:
                return self.target_id == conversation.session_id

    def message(self, conversation: Conversation) -> str:
        whom = {
            SwitchScope.GLOBAL: "all agents",
            SwitchScope.SERVER: f"the MCP server '{conversation.server_name}'",
            SwitchScope.AGENT: "this agent",
            SwitchScope.SESSION: "this session",
        }[self.scope]
        reason = f" Reason: {self.reason}" if self.reason else ""
        return f"Gatehold stopped this: a kill switch is engaged for {whom}.{reason}"


class GrantRule(BaseModel):
    """A grant in force, or yet to come (addendum 01, A8)."""

    id: str
    rule: Rule
    starts_at: datetime
    expires_at: datetime

    def applies(self, call: Call, scopes: dict[str, list[str]], moment: datetime) -> bool:
        return self.starts_at <= moment < self.expires_at and self.rule.applies_to(call, scopes)


class Snapshot(BaseModel):
    """Everything needed to decide about the calls to one server."""

    switches: list[Switch] = []
    """Engaged kill switches that can apply to this server."""
    policies: list[Policy]
    server_status: ServerStatus
    tools: dict[str, ToolHashes]
    tool_approval: ToolApprovalMode = ToolApprovalMode.OFF
    profiles: dict[str, Profile] = {}
    """By agent id. Only the rules that can apply to this server."""
    scopes: dict[str, list[str]] = {}
    """Data scopes, with the tags each stands for."""
    grants: dict[str, list[GrantRule]] = {}
    """By agent id. Only those whose rules can apply to this server."""
    caps: list[Cap] = []
    """Usage caps that are enabled."""
    quarantine: QuarantineAction | None = None
    """What happens to tool results with instructions for the agent in them, on this server."""
    exceeded: list[Exceeded] = []
    """Caps for agents or everyone that the server counted as exceeded."""

    @property
    def enforcing(self) -> bool:
        return (
            self.server_status is ServerStatus.BLOCKED
            or bool(self.switches)
            or self.tool_approval is ToolApprovalMode.ENFORCE
            or any(p.enforces for p in self.policies)
            or any(p.mode is ProfileMode.ENFORCE for p in self.profiles.values())
            or any(cap.action is CapAction.BLOCK for cap in self.caps)
        )

    @property
    def idle(self) -> bool:
        return (
            self.server_status is not ServerStatus.BLOCKED
            and not self.switches
            and self.tool_approval is ToolApprovalMode.OFF
            and not self.profiles
            and not self.caps
            and self.quarantine is None
            and not any(policy.enabled for policy in self.policies)
        )

    @property
    def hides_tools(self) -> bool:
        return self.tool_approval is ToolApprovalMode.ENFORCE


Source = Callable[[str], Snapshot]
"""Returns what is in force for a server, by id. Raises if that is not known."""


class _AmbiguousError(ValueError):
    """Different programs could understand the message differently."""


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _AmbiguousError
    return result


def _read(raw: bytes) -> list[dict[str, Any]]:
    """The messages in ``raw``, if there is only one way to read them. A server might use another
    of two values with the same key, ignore the case of keys, or end a line at a carriage
    return."""
    if b"\r" in raw.strip():
        raise _AmbiguousError
    decoded = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    items = decoded if isinstance(decoded, list) else [decoded]
    for item in items:
        if not isinstance(item, dict):
            raise _AmbiguousError
        _check_keys(item, _ENVELOPE)
        if item.get("method") == "tools/call":
            params = item.get("params")
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                raise _AmbiguousError
            _check_keys(params, _CALL)
    return items


def _check_keys(value: dict[str, Any], known: set[str]) -> None:
    if any(key not in known and key.lower() in known for key in value):
        raise _AmbiguousError


@dataclass(frozen=True)
class Check:
    rulings: tuple[Ruling, ...] = ()
    blocked: bool = False
    reply: bytes | None = None
    """What the agent gets in place of an answer. Nothing if it was not waiting for one."""

    @property
    def held(self) -> Ruling | None:
        """The one call that has to wait for a person, if it does."""
        return next((ruling for ruling in self.rulings if ruling.approval), None)


PASS = Check()


def _error(request_id: Any, message: str, ruling: Ruling | None = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": BLOCKED_CODE, "message": message}
    data = {}
    if ruling and ruling.policy:
        data["policy"] = ruling.policy
    if ruling and ruling.matched_rule_id:
        data["rule"] = ruling.matched_rule_id
    if ruling and ruling.ref:
        # Searchable in the console: it is the id of the event that records the call.
        data["ref"] = ruling.ref
        error["message"] = f"{message} Reference: {ruling.ref}"
    if data:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def _refuse(items: list[dict[str, Any]], rulings: list[Ruling]) -> Check:
    """Messages that were sent together are refused together."""
    first = next(ruling for ruling in rulings if ruling.decision is Decision.BLOCK)
    blocked = [
        ruling
        if ruling.decision is Decision.BLOCK
        else replace(ruling, decision=Decision.BLOCK, policy=first.policy, message="")
        for ruling in rulings
    ]
    errors = [
        _error(item["id"], ruling.message or f"Not sent. {first.message}", ruling)
        for item, ruling in zip(items, blocked, strict=True)
        if "method" in item and "id" in item
    ]
    reply = json.dumps(errors if len(items) > 1 else errors[0]).encode() if errors else None
    return Check(tuple(blocked), blocked=True, reply=reply)


MAX_REASON = 1000
"""What the server accepts. It refuses a longer one, and the call could not be approved."""


def _both(first: ApprovalNeed | None, second: ApprovalNeed | None) -> ApprovalNeed | None:
    """Everything that asks for approval, for the person who decides."""
    need = first or second
    if need is None:
        return None
    if first and second:
        need = replace(
            second,
            reason=f"{first.reason} {second.reason}",
            timeout_s=first.timeout_s,
            rule_id=first.rule_id,
        )
    if len(need.reason) > MAX_REASON:
        need = replace(need, reason=need.reason[: MAX_REASON - 1] + "…")
    return need


def _granted(snapshot: Snapshot, agent_id: str, call: Call) -> GrantRule | None:
    if not (grants := snapshot.grants.get(agent_id)):
        return None
    moment = datetime.now(UTC)
    return next((grant for grant in grants if grant.applies(call, snapshot.scopes, moment)), None)


class Guard:
    def __init__(self, source: Source, on_failure: OnFailure) -> None:
        self._source = source
        self._on_failure = on_failure
        self._was_enforcing = False
        self._failing = False
        self._lock = threading.Lock()

    def check(self, raw: bytes, conversation: Conversation) -> Check:
        try:
            snapshot = self._source(conversation.server_id)
            self._was_enforcing = snapshot.enforcing
            check = PASS if snapshot.idle else self._check(raw, conversation, snapshot)
        except Exception as error:
            return self._failed(raw, error)
        if self._failing:
            self._failing = False
            log.info("policies_checked_again")
        return check

    def blocks_server(self, server_id: str) -> bool:
        try:
            return self._source(server_id).server_status is ServerStatus.BLOCKED
        except Exception:
            return False  # calls are still decided by ``check``

    def _check(self, raw: bytes, conversation: Conversation, snapshot: Snapshot) -> Check:
        refusal = f"Gatehold blocked the MCP server '{conversation.server_name}'."
        try:
            items = _read(raw)
        except (ValueError, RecursionError):
            if not snapshot.enforcing:
                return PASS
            message = (
                refusal
                if snapshot.server_status is ServerStatus.BLOCKED
                else "Gatehold blocked a message that it could not read reliably."
            )
            return Check(
                (Ruling(Decision.BLOCK, None, message),),
                blocked=True,
                reply=json.dumps(_error(None, message)).encode(),
            )
        if not items:
            return PASS
        stopped = next((s for s in snapshot.switches if s.stops(conversation)), None)
        if stopped and any("method" in item and "id" in item for item in items):
            message = stopped.message(conversation)
            return _refuse(
                items, [Ruling(Decision.BLOCK, None, message, ref=_ref(item)) for item in items]
            )
        if snapshot.server_status is ServerStatus.BLOCKED:
            return _refuse(
                items,
                [Ruling(Decision.BLOCK, None, refusal, ref=_ref(item)) for item in items],
            )
        rulings = [self._rule(item, conversation, snapshot) for item in items]
        if len(items) > 1 and any(ruling.approval for ruling in rulings):
            # One call can wait; a batch would hold up the others.
            message = "Gatehold blocked this batch: a call in it needs a person's approval."
            rulings = [
                replace(r, decision=Decision.BLOCK, message=message, approval=None)
                if r.approval
                else r
                for r in rulings
            ]
        if any(ruling.decision is Decision.BLOCK for ruling in rulings):
            return _refuse(items, rulings)
        return Check(tuple(rulings))

    def stopped(self, conversation: Conversation) -> str | None:
        """Why a switch or a server block stops this conversation now. For calls that waited."""
        try:
            snapshot = self._source(conversation.server_id)
        except Exception:
            return None
        found = next((s for s in snapshot.switches if s.stops(conversation)), None)
        if found:
            return found.message(conversation)
        if snapshot.server_status is ServerStatus.BLOCKED:
            return f"Gatehold blocked the MCP server '{conversation.server_name}'."
        return None

    @staticmethod
    def _rule(item: dict[str, Any], conversation: Conversation, snapshot: Snapshot) -> Ruling:
        conversation.identify(item)
        method = item.get("method")
        if method == "tools/list" and "id" in item and snapshot.hides_tools:
            conversation.asked_for_tools.add(json.dumps(item["id"]))
        if method != "tools/call":
            return ALLOWED
        if snapshot.quarantine is not None and "id" in item:
            if len(conversation.called) >= MAX_CALLED:  # refused calls get no result
                conversation.called.clear()
            conversation.called.add(json.dumps(item["id"]))
        params = item["params"]
        tool, arguments = params["name"], params.get("arguments")

        hashes = snapshot.tools.get(tool)
        # What this agent was last told, which the server may not have heard of yet.
        seen = conversation.listed.get(tool)
        current = seen or (hashes and hashes.current)
        if hashes is None or hashes.approved is None:
            state = ToolState.NEW
        else:
            state = ToolState.APPROVED if hashes.approved == current else ToolState.CHANGED
        approval = hashes.state(seen) if hashes else ToolApprovalState.PENDING

        name = conversation.agent_name
        call = Call(
            agent=agent_names(name, client_type(name).value, conversation.agent_id),
            server=frozenset({conversation.server_name.lower(), conversation.server_id.lower()}),
            tool=tool,
            arguments=arguments,
            server_status=snapshot.server_status,
            tool_state=state,
            examine=partial(examine, conversation, tool, arguments),
        )
        found = Ruling(Decision.ALLOW, ref=new_id())
        alert = False
        need: ApprovalNeed | None = None

        # 4. Tool approval
        if (
            approval is not ToolApprovalState.APPROVED
            and (mode := snapshot.tool_approval) is not ToolApprovalMode.OFF
        ):
            found = replace(found, tags=(f"tool:{approval.value}",))
            if mode is ToolApprovalMode.ENFORCE:
                why = (
                    "an administrator rejected it"
                    if approval is ToolApprovalState.REJECTED
                    else "it waits for an administrator's approval"
                )
                message = f"Gatehold blocked this call to '{tool}': {why}."
                return replace(found, decision=Decision.BLOCK, message=message)
            alert = True

        # 5. The agent's profile, which in learning mode only records what it would do.
        if profile := snapshot.profiles.get(conversation.agent_id):
            verdict = profile.judge(call, snapshot.scopes)
            found = replace(
                found,
                profile_decision=verdict.effect.value,
                matched_rule_id=verdict.rule.id if verdict.rule else None,
            )
            if verdict.effect is not Effect.ALLOW and (
                grant := _granted(snapshot, conversation.agent_id, call)
            ):
                found = replace(
                    found,
                    profile_decision=Effect.ALLOW.value,
                    matched_rule_id=grant.rule.id,
                    grant_id=grant.id,
                )
            elif verdict.effect is Effect.DENY and profile.mode is ProfileMode.ENFORCE:
                message = (
                    f"Gatehold blocked this call: the profile of '{name}' does not allow "
                    f"'{tool}' on '{conversation.server_name}'."
                )
                return replace(found, decision=Decision.BLOCK, message=message)
            if verdict.effect is Effect.REQUIRE_APPROVAL and profile.mode is ProfileMode.ENFORCE:
                rule = verdict.rule
                need = ApprovalNeed(
                    f"The profile of '{name}' asks a person to approve '{tool}'.",
                    timeout_s=rule.approval_timeout_s if rule else None,
                    rule_id=rule.id if rule else None,
                )
            elif verdict.effect is not Effect.ALLOW:
                alert = alert or profile.mode is ProfileMode.MONITOR

        # 6. Policies
        ruling = decide(snapshot.policies, call)
        decision, message = ruling.decision, ruling.message
        if decision is Decision.ALLOW and alert:
            decision = Decision.ALERT

        # 7. Usage caps. Only calls that go to the server count.
        if decision is not Decision.BLOCK and snapshot.caps:
            size = len(json.dumps(params, separators=(",", ":"), ensure_ascii=False).encode())
            moment = time.time()
            if cap := _over(snapshot, conversation, size, tool, moment):
                found = replace(found, cap_triggered=cap.id, tags=(*found.tags, f"cap:{cap.id}"))
                if cap.action is CapAction.BLOCK:
                    whose = {
                        CapScope.SESSION: "this session",
                        CapScope.AGENT: "this agent",
                        CapScope.GLOBAL: "all agents together",
                    }[cap.scope]
                    message = (
                        f"Gatehold blocked this call: {whose} went over a usage cap of "
                        f"{cap.describe()}."
                    )
                    return replace(found, decision=Decision.BLOCK, message=message)
                if decision is Decision.ALLOW:
                    decision = Decision.ALERT
            conversation.meter.add(size, tool, moment)

        # 8. Approval, which the profile asks for before any policy. A block wins over it.
        need = None if decision is Decision.BLOCK else _both(need, ruling.approval)
        return replace(
            found,
            decision=decision,
            policy=ruling.policy,
            message=message,
            approval=need,
        )

    def answer(self, raw: bytes, conversation: Conversation) -> bytes:
        """What the agent gets from the server: lists of tools leave out those that the agent
        may not use, and results with instructions for the agent in them are quarantined.
        Anything else is passed on as it is."""
        if conversation.called and b'"result"' in raw:
            raw = self._quarantine(raw, conversation)
        if not conversation.asked_for_tools or b'"tools"' not in raw:
            return raw
        try:
            snapshot = self._source(conversation.server_id)
            decoded = json.loads(raw)
        except Exception:
            return raw
        items = decoded if isinstance(decoded, list) else [decoded]
        changed = False
        for item in items:
            if not isinstance(item, dict):
                continue
            key = json.dumps(item.get("id"))
            if key not in conversation.asked_for_tools:
                continue
            conversation.asked_for_tools.discard(key)
            result = item.get("result")
            if not isinstance(result, dict):
                continue
            listed = result.get("tools")
            if not snapshot.hides_tools or not isinstance(listed, list):
                continue
            kept = [tool for tool in listed if _approved(tool, snapshot)]
            if len(kept) != len(listed):
                result["tools"] = kept
                changed = True
        if not changed:
            return raw
        text = json.dumps(decoded if isinstance(decoded, list) else items[0], ensure_ascii=False)
        end = raw[len(raw.rstrip()) :]
        return text.encode() + end

    def _quarantine(self, raw: bytes, conversation: Conversation) -> bytes:
        try:
            decoded = json.loads(raw)
            if not isinstance(decoded, dict):
                return raw
            key = json.dumps(decoded.get("id"))
            if key not in conversation.called:
                return raw
            conversation.called.discard(key)
            action = self._source(conversation.server_id).quarantine
            found = quarantine(raw, action) if action else None
        except Exception as error:
            log.error("quarantine_failed", error=type(error).__name__)
            return raw
        if found is None:
            return raw
        conversation.quarantined[key] = (found.action.value, found.original_hash)
        return found.raw + raw[len(raw.rstrip()) :]

    def _failed(self, raw: bytes, error: Exception) -> Check:
        closed = self._on_failure == "closed" or (
            self._on_failure == "auto" and self._was_enforcing
        )
        with self._lock:
            first, self._failing = not self._failing, True
        if first:
            log.error(
                "POLICIES_NOT_CHECKED",
                problem=type(error).__name__,
                effect="all tool calls are blocked"
                if closed
                else "tool calls go through unchecked",
            )
        if not closed:
            return PASS
        message = "Gatehold blocked this call because it cannot check its policies right now."
        ruling = Ruling(Decision.BLOCK, None, message)
        try:
            items = _read(raw)
        except (ValueError, RecursionError):
            reply = json.dumps(_error(None, message)).encode()
            return Check((ruling,), blocked=True, reply=reply)
        if not any(item.get("method") == "tools/call" for item in items):
            return PASS
        return _refuse(items, [replace(ruling, ref=_ref(item)) for item in items])


def refuse(raw: bytes, ruling: Ruling) -> Check:
    """Refuse one call that was allowed at first, such as one that waited for a person."""
    blocked = replace(ruling, decision=Decision.BLOCK)
    try:
        items = _read(raw)
    except (ValueError, RecursionError):
        return Check(
            (blocked,), blocked=True, reply=json.dumps(_error(None, ruling.message)).encode()
        )
    return _refuse(items, [blocked] * len(items))


def _ref(item: dict[str, Any]) -> str | None:
    return new_id() if item.get("method") == "tools/call" else None


def _approved(tool: Any, snapshot: Snapshot) -> bool:
    if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
        return False
    hashes = snapshot.tools.get(tool["name"])
    seen = definition_hash(tool)
    return hashes is not None and hashes.state(seen) is ToolApprovalState.APPROVED


def examine(conversation: Conversation, tool: str, arguments: Any) -> tuple[Analysis, bool]:
    redactor = Redactor()
    safe = redactor.value(arguments)
    analysis = conversation.analyzer.request("", tool, safe, redactor)
    analysis.tags = [*redactor.tags, *analysis.tags]
    return analysis, redactor.partial


def _over(
    snapshot: Snapshot, conversation: Conversation, size: int, tool: str, moment: float
) -> Cap | None:
    """The cap that this call goes over, if any. One that blocks comes first."""
    agent = conversation.agent_id
    found: Cap | None = None
    for cap in snapshot.caps:
        if not cap.applies(agent) or (found and found.action is CapAction.BLOCK):
            continue
        if cap.scope is CapScope.SESSION:
            value = conversation.meter.value(cap.metric, cap.window_s, moment, (size, tool))
            over = value > cap.limit
        else:
            over = any(
                exceeded.cap_id == cap.id
                and exceeded.agent_id in (None, agent)
                and exceeded.until.timestamp() > moment
                for exceeded in snapshot.exceeded
            )
        if over:
            found = cap
    return found
