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
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from functools import cached_property, partial
from pathlib import Path
from typing import Any, Literal

import structlog
from pydantic import BaseModel

from gatehold.control import (
    CapAction,
    CapScope,
    Effect,
    ProfileMode,
    QuarantineAction,
    Reach,
    SwitchScope,
    ToolApprovalMode,
    ToolApprovalState,
)
from gatehold.engine.analyze import Analysis, strings
from gatehold.engine.flow import Place, Sending
from gatehold.events import (
    ApprovalNeed,
    Decision,
    Ruling,
    ServerStatus,
    Transport,
    client_type,
    new_id,
)
from gatehold.policy.caps import Cap, Exceeded
from gatehold.policy.model import ALLOWED, Call, Policy, ToolState, agent_names, decide
from gatehold.policy.profile import Profile, Rule
from gatehold.policy.quarantine import quarantine
from gatehold.policy.window import Later, Note
from gatehold.proxy.conversation import Conversation, Open, definition_hash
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
    reach: Reach | None = None
    """Where this server passes on what it is given, if an administrator said so."""
    code_host: str | None = None
    """Where its tools look for repositories, such as ``github.com``."""
    private_repositories: dict[str, datetime] = {}
    """Which ones belong to the person and are private, and until when that counts."""

    @property
    def place(self) -> Place:
        approved = self.server_status is ServerStatus.APPROVED
        moment = datetime.now(UTC)
        return Place(
            approved=approved,
            reach=self.reach if approved else None,
            code_host=self.code_host if approved else None,
            private={name for name, until in self.private_repositories.items() if until > moment},
        )

    @property
    def strange(self) -> bool:
        """Whether what this server answers can come from anybody."""
        return self.place.reach not in (Reach.OWN, Reach.NOWHERE)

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

    @cached_property
    def chained(self) -> list[Policy]:
        """Policies that look at what was read before."""
        return [policy for policy in self.policies if policy.enabled and policy.chained]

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
    instead: bytes | None = None
    """What the server gets in place of the agent's answer to its question, if that is blocked."""
    items: list[dict[str, Any]] | None = field(default=None, compare=False, repr=False)
    """The messages, if they were read already."""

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
    # The server asked something and waits. It learns that there is no answer, and not why.
    unanswered = [
        {
            "jsonrpc": "2.0",
            "id": item["id"],
            "error": {"code": BLOCKED_CODE, "message": "The client did not answer this."},
        }
        for item in items
        if "method" not in item and "id" in item
    ]
    instead = None
    if unanswered:
        instead = json.dumps(unanswered if len(items) > 1 else unanswered[0]).encode()
    return Check(tuple(blocked), blocked=True, reply=reply, instead=instead)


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


STRANGE = "outside:server"
"""On answers from a server that nobody approved, or that gets what it says from others."""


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
            check = self._failed(raw, error)
            if not check.blocked:
                self.passed(raw, conversation, check)
            return check
        if not check.blocked and check.held is None:
            self.passed(raw, conversation, check)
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
        return Check(tuple(rulings), items=items)

    def passed(self, raw: bytes, conversation: Conversation, check: Check = PASS) -> None:
        """A message goes on to the server, now or after a person approved it. What it asks for is
        kept until the answer comes."""
        try:
            items = check.items
            if items is None:
                decoded = json.loads(raw)
                items = decoded if isinstance(decoded, list) else [decoded]
            refs: list[str | None] = [ruling.ref for ruling in check.rulings]
            if len(refs) != len(items):
                refs = [None] * len(items)
            for item, ref in zip(items, refs, strict=True):
                if not isinstance(item, dict) or "id" not in item:
                    continue
                asked = subject(item, conversation)
                key = json.dumps(item["id"])
                if "method" not in item:
                    conversation.questions.pop(key, None)
                else:
                    # Also what is only part of the protocol, whose answer says nothing.
                    opened = _opened(conversation, *asked) if asked else Open("", None, set(), "")
                    opened.event = ref
                    conversation.open[key] = opened
                    if len(conversation.open) > MAX_OPEN:
                        conversation.open.popitem(last=False)
        except Exception as error:
            # Recorded as unreadable elsewhere. An answer that belongs to nothing is examined too.
            log.debug("request_not_understood", error=type(error).__name__)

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
        if method != "tools/call" and snapshot.chained:
            other = subject(item, conversation)
            if other is None:
                return ALLOWED
            # Only policies that are made for this: ``tools: "*"`` never meant these before.
            call = _call(conversation, snapshot, *other, ToolState.APPROVED)
            return replace(decide(snapshot.chained, call), ref=new_id())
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
        call = _call(conversation, snapshot, tool, arguments, state)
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

        # 6. Policies. One that remembers reads is worth nothing if a tool can change its notes.
        if any(policy.enforces for policy in snapshot.chained) and _touches_notes(
            arguments, conversation
        ):
            message = "Gatehold blocked this call: it names the folder where Gatehold keeps notes."
            return replace(found, decision=Decision.BLOCK, message=message)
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
        Anything else is passed on as it is.

        What the agent is about to learn is noted first, so that no later call can come before
        the note."""
        if (refused := self.learn(raw, conversation)) is not None:
            return refused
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

    def learn(self, raw: bytes, conversation: Conversation) -> bytes | None:
        """Write down what this message tells the agent. If other wrappers cannot learn of it and
        a policy depends on that, the agent gets this in place of the message."""
        if raw.isspace():
            return None
        lost = False
        notes: list[Note] = []
        ids: list[Any] = []
        try:
            decoded = json.loads(raw)
            for item in decoded if isinstance(decoded, list) else [decoded]:
                notes += _learned(item, conversation)
                if isinstance(item, dict) and "id" in item and "method" not in item:
                    ids.append(item["id"])
        except Exception as error:
            # Not JSON, or something unforeseen in it. The agent may understand it all the same.
            if conversation.open:
                notes = list(_all_open(conversation))
            log.debug("answer_not_understood", error=type(error).__name__)
        if notes and self._strange(conversation):
            notes = [replace(note, tags=(*note.tags, STRANGE)) for note in notes]
        window = conversation.window
        waits = isinstance(window, Later) and not window.ready
        if waits and not self.remembers(conversation):
            # No policy depends on it yet, so nobody has to wait until the window is known.
            assert isinstance(window, Later)  # noqa: S101 (narrows the type)
            for note in notes:
                window.soon(note)
            return None
        for note in notes:
            try:
                conversation.notes.write(note)
            except OSError as error:
                log.error("note_not_written", error=type(error).__name__)
                lost = lost or self._matters(note, conversation)
        if not lost:
            return None
        message = (
            "Gatehold held back this answer: it is sensitive, and Gatehold could not note that "
            "the agent read it. Is the disk full?"
        )
        errors = [_error(request_id, message) for request_id in ids]
        if not errors:
            return b""
        end = raw[len(raw.rstrip()) :]
        return json.dumps(errors if len(errors) > 1 else errors[0]).encode() + end

    def _strange(self, conversation: Conversation) -> bool:
        try:
            return self._source(conversation.server_id).strange
        except Exception:
            return True

    def remembers(self, conversation: Conversation) -> bool:
        """Whether a policy looks at what the agent read before."""
        try:
            return bool(self._source(conversation.server_id).chained)
        except Exception:
            return True

    def learn_unread(self, conversation: Conversation) -> None:
        """The agent gets an answer that is too long to be looked at."""
        waiting: list[Open | None] = [*conversation.open.values()]
        for asked in waiting or [None]:
            tool, tags = (asked.tool, asked.tags) if asked else ("mcp:answer", set())
            note = _as_note(conversation, tool, tags, partial=True, asked=asked)
            try:
                conversation.notes.write(note)
            except OSError as error:
                log.error("note_not_written", error=type(error).__name__)

    def _matters(self, note: Note, conversation: Conversation) -> bool:
        """Whether a policy in force depends on this note."""
        try:
            chained = self._source(conversation.server_id).chained
        except Exception:
            return self._was_enforcing
        return any(
            after.fits(note, unknown=True)
            for policy in chained
            if policy.enforces
            for after in policy.conditions.after or []
        )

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


MAX_OPEN = 10_000
_ASKS = {
    "resources/read": "mcp:resources/read",
    "resources/subscribe": "mcp:resources/subscribe",
    "prompts/get": "mcp:prompts/get",
    "completion/complete": "mcp:completion",
}
"""What an agent can ask a server besides calling a tool, as policies name it."""
_ANSWERS = {
    "sampling/createMessage": "mcp:sampling",
    "elicitation/create": "mcp:elicitation",
}
"""What a server can ask an agent. The answer goes to the server."""


def subject(item: dict[str, Any], conversation: Conversation) -> tuple[str, Any] | None:
    """What a message from the agent hands to the server, as a tool and its arguments. Nothing if
    it is only part of the protocol."""
    method = item.get("method")
    if isinstance(method, str):
        params = item.get("params")
        if method == "tools/call" and isinstance(params, dict):
            return str(params.get("name")), params.get("arguments")
        if name := _ASKS.get(method):
            params = params if isinstance(params, dict) else {}
            return name, {key: value for key, value in params.items() if key != "_meta"}
        return None
    if "result" in item and (name := conversation.questions.get(json.dumps(item.get("id")))):
        return name, item["result"]
    return None


def _opened(conversation: Conversation, tool: str, arguments: Any) -> Open:
    flow = conversation.analyzer.flow
    local = conversation.transport is Transport.STDIO
    return Open(
        tool=tool,
        arguments=arguments,
        tags=flow.reads(tool, arguments, local=local) | flow.outside(tool, arguments),
        of=conversation.fingerprint(conversation.server_id, tool, arguments),
    )


def _learned(item: Any, conversation: Conversation) -> Iterator[Note]:
    """What one message from the server tells the agent."""
    if not isinstance(item, dict):
        yield from _all_open(conversation)
        return
    flow = conversation.analyzer.flow
    method = item.get("method")
    if isinstance(method, str):
        if "id" in item and (name := _ANSWERS.get(method)):
            conversation.questions[json.dumps(item["id"])] = name
            if len(conversation.questions) > MAX_OPEN:
                conversation.questions.popitem(last=False)
        # Such as progress, which can have content too.
        yield from _all_open(conversation)
        found, partly = flow.answered(item.get("params"))
        if found or partly:
            yield _as_note(conversation, f"mcp:{method}", found, partial=partly)
        return
    asked = conversation.open.pop(json.dumps(item.get("id")), None)
    body = {key: item[key] for key in ("result", "error") if key in item}
    if asked is None:
        # Nobody asked, or it was answered already. The agent may read it all the same.
        found, partly = flow.answered(body)
        yield from _all_open(conversation)
        if found or partly:
            yield _as_note(conversation, "mcp:answer", found, partial=partly)
        return
    if not asked.tool:
        return
    found, partly = flow.answered(body)
    if flow.only_failed(body) and not found:
        return
    yield _as_note(conversation, asked.tool, asked.tags | found, partial=partly, asked=asked)


def _all_open(conversation: Conversation) -> Iterator[Note]:
    """For a message that may belong to any request that waits."""
    for asked in list(conversation.open.values()):
        if asked.tags and not asked.noted:
            asked.noted = True
            yield _as_note(conversation, asked.tool, asked.tags, asked=asked)


def _as_note(
    conversation: Conversation,
    tool: str,
    tags: set[str],
    *,
    partial: bool = False,
    asked: Open | None = None,
) -> Note:
    return Note(
        ts=time.time(),
        server_id=conversation.server_id,
        server=conversation.server_name,
        tool=tool[:200],
        tags=tuple(sorted(tags)),
        of=asked.of if asked else conversation.fingerprint(conversation.server_id, tool),
        event=asked.event if asked else None,
        partial=partial,
    )


def _touches_notes(arguments: Any, conversation: Conversation) -> bool:
    folder = conversation.notes.folder
    if folder is None:
        return False
    whole = str(folder)
    home = str(Path.home())
    names = [whole]
    if whole.startswith(home + "/"):
        names += [sign + whole[len(home) :] for sign in ("~", "$HOME", "${HOME}")]
    return any(name in text for _, text in strings(arguments) for name in names)


def _call(
    conversation: Conversation, snapshot: Snapshot, tool: str, arguments: Any, state: ToolState
) -> Call:
    name = conversation.agent_name

    def itself() -> Note | None:
        opened = _opened(conversation, tool, arguments)
        tags = {tag for tag in opened.tags if tag.startswith("source:")}
        return _as_note(conversation, tool, tags, asked=opened) if tags else None

    def send() -> Sending:
        found, _ = call.analysis
        return conversation.analyzer.flow.sending(tool, arguments, snapshot.place, found)

    call = Call(
        agent=agent_names(name, client_type(name).value, conversation.agent_id),
        server=frozenset({conversation.server_name.lower(), conversation.server_id.lower()}),
        tool=tool,
        arguments=arguments,
        server_status=snapshot.server_status,
        tool_state=state,
        examine=partial(examine, conversation, tool, arguments),
        look_back=conversation.notes.read,
        itself=itself,
        send=send,
        digest=conversation.fingerprint,
    )
    return call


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
