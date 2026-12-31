"""What a policy says, and whether a tool call falls under it (spec section 8)."""

import hashlib
import json
import re
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from enum import StrEnum
from fnmatch import fnmatchcase
from functools import cached_property
from typing import Annotated, Any, Self

import re2
import yaml
from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)

from gatehold.control import PolicyAction
from gatehold.engine.analyze import RISKS, Analysis
from gatehold.engine.flow import Sending, Sends
from gatehold.events import ApprovalNeed, Decision, PolicyMode, Ruling, ServerStatus
from gatehold.policy.destinations import destinations, hosts, in_domains
from gatehold.policy.window import Note, Seen

TAG_KINDS = ("secret:", "source:", "sink:", "payload:", "chain:")


class ToolState(StrEnum):
    NEW = "new"  # never approved
    APPROVED = "approved"
    CHANGED = "changed"  # no longer what was approved


def _regex(pattern: str) -> str:
    # RE2 takes time proportional to the text. Python's own engine could be made to hang by
    # arguments written for that purpose.
    options = re2.Options()
    options.log_errors = False
    try:
        re2.compile(pattern, options)
    except re2.error as error:
        detail = error.args[0]
        detail = detail.decode(errors="replace") if isinstance(detail, bytes) else detail
        raise ValueError(f"not a valid RE2 pattern: {detail}") from None
    return pattern


def _risk(pattern: str) -> str:
    if not any(fnmatchcase(risk, pattern) for risk in RISKS):
        raise ValueError(f"no such risk. Known: {', '.join(sorted(RISKS))}")
    return pattern


def _tag(pattern: str) -> str:
    if not pattern.startswith(TAG_KINDS):
        raise ValueError(f"tags start with one of: {', '.join(TAG_KINDS)}")
    return pattern


READ_KINDS = ("source:", "outside:")


def _read_tag(pattern: str) -> str:
    if not pattern.startswith(READ_KINDS):
        raise ValueError(f"tags of what was read start with one of: {', '.join(READ_KINDS)}")
    return pattern


def _as_list(value: Any) -> Any:
    return value if isinstance(value, list) or value is None else [value]


Regex = Annotated[str, AfterValidator(_regex)]
Word = Annotated[str, StringConstraints(min_length=1, max_length=300)]
Words = Annotated[list[Word], BeforeValidator(_as_list), Field(min_length=1)]


Tags = Annotated[
    list[Annotated[str, AfterValidator(_tag)]], BeforeValidator(_as_list), Field(min_length=1)
]
Risks = Annotated[
    list[Annotated[str, AfterValidator(_risk)]], BeforeValidator(_as_list), Field(min_length=1)
]


class _Part(BaseModel):
    # Unknown fields are refused: a misspelled condition would otherwise never apply.
    model_config = ConfigDict(extra="forbid", frozen=True)

    @model_validator(mode="before")
    @classmethod
    def _nothing_empty(cls, data: Any) -> Any:
        # ``not_domain:`` with nothing after it would otherwise count as not given.
        if isinstance(data, dict) and (empty := [str(k) for k, v in data.items() if v is None]):
            raise ValueError(f"nothing given for: {', '.join(empty)}")
        return data


class Scope(_Part):
    """Which calls the policy is about. Patterns may use ``*``, and case does not matter."""

    agents: Words | None = None
    """Names as clients give them, or ids. Not proof of who is calling."""
    servers: Words | None = None
    tools: Words | None = None


class Match(_Part):
    """Applies if any one value passes every test that is given here."""

    domain: Words | None = None
    not_domain: Words | None = None
    equals: Annotated[list[str | int | float | bool], BeforeValidator(_as_list)] | None = None
    not_equals: Annotated[list[str | int | float | bool], BeforeValidator(_as_list)] | None = None
    matches: Regex | None = None
    not_matches: Regex | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("needs at least one test")
        return self

    @cached_property
    def _patterns(self) -> tuple[Any, Any]:
        return (
            re2.compile(self.matches) if self.matches is not None else None,
            re2.compile(self.not_matches) if self.not_matches is not None else None,
        )

    def passes(self, text: str, found: list[str]) -> bool:
        wanted, unwanted = self._patterns
        return not (
            (self.domain and not any(in_domains(host, self.domain) for host in found))
            or (self.not_domain and all(in_domains(host, self.not_domain) for host in found))
            or (self.equals is not None and text not in map(_text, self.equals))
            or (self.not_equals is not None and text in map(_text, self.not_equals))
            or (wanted and not wanted.search(text))
            or (unwanted and unwanted.search(text))
        )


class DomainMatch(_Part):
    domain: Words | None = None
    not_domain: Words | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("needs domain or not_domain")
        return self


_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86_400}


class After(_Part):
    """An answer that the agent got earlier in the same window. All that is given has to fit."""

    tags: (
        Annotated[
            list[Annotated[str, AfterValidator(_read_tag)]],
            BeforeValidator(_as_list),
            Field(min_length=1),
        ]
        | None
    ) = None
    """What was read, such as ``source:env_file``, or who wrote it, such as ``outside:web``."""
    servers: Words | None = None
    tools: Words | None = None
    within: Annotated[str, StringConstraints(pattern=r"^[1-9]\d{0,4}[smhd]$")] | None = None
    """At most this long ago, such as ``2h``. Otherwise for as long as the window is open."""

    @model_validator(mode="after")
    def _check(self) -> Self:
        if not self.model_fields_set - {"within"}:
            raise ValueError("needs tags, servers or tools")
        return self

    def fits(self, note: Note, *, unknown: bool = False, moment: float | None = None) -> bool:
        """``unknown`` says that an answer which could hold anything fits as well."""
        return (
            _any_like([note.server.lower(), note.server_id.lower()], self.servers)
            and _any_like([note.tool.lower()], self.tools)
            and ((unknown and note.partial) or _any_like(note.tags, self.tags))
            and (
                self.within is None
                or note.ts
                >= (moment or time.time()) - int(self.within[:-1]) * _UNITS[self.within[-1]]
            )
        )


class SendLevel(StrEnum):
    LIKELY = "likely"  # known to send something outside
    POSSIBLE = "possible"  # also whatever could, or of which nobody has said that it cannot


class Conditions(_Part):
    """All that are given have to hold."""

    arg_matches: dict[Word, Match] | None = None
    """By argument name. ``message.to`` looks inside objects and lists."""
    destination: DomainMatch | None = None
    """Where the call sends something, whatever the argument is called."""
    tags: Tags | None = None
    """What detection noticed, such as ``sink:email`` or ``secret:*``."""
    risks: Risks | None = None
    """Dangerous actions, as recognised by detection class GH-05."""
    server_status: Annotated[list[ServerStatus], BeforeValidator(_as_list)] | None = None
    tool_state: Annotated[list[ToolState], BeforeValidator(_as_list)] | None = None
    after: Annotated[list[After], BeforeValidator(_as_list), Field(min_length=1)] | None = None
    """What the agent read before. All of them, in any order."""
    sends: SendLevel | None = None
    """Whether the call can carry something outside."""


def _nothing_seen() -> Seen:
    return Seen()


@dataclass
class Call:
    """A tool call that is about to be made, or was."""

    agent: frozenset[str]
    """All names it goes by, in lower case."""
    server: frozenset[str]
    tool: str
    arguments: Any
    server_status: ServerStatus
    tool_state: ToolState
    examine: Callable[[], tuple[Analysis, bool]]
    """Tags and signals, and whether the arguments were too long to be searched completely.
    Only called if a policy needs it."""

    look_back: Callable[[], Seen] = _nothing_seen
    """What the agent has read. Only called if a policy needs it."""
    itself: Callable[[], Note | None] = lambda: None
    """What this call reads: one that attaches a key file reads and sends at once."""
    send: Callable[[], Sending] = lambda: Sending(Sends.NO)
    digest: Callable[..., str] | None = None
    moment: float | None = None
    """When it was made, for one that was recorded. Otherwise now."""

    @cached_property
    def seen(self) -> Seen:
        return self.look_back()

    @cached_property
    def own(self) -> Note | None:
        return self.itself()

    @cached_property
    def sending(self) -> Sending:
        return self.send()

    @cached_property
    def analysis(self) -> tuple[Analysis, bool]:
        return self.examine()

    @cached_property
    def destinations(self) -> list[str]:
        return list(destinations(self.arguments))


def _text(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value)


def _leaves(value: Any) -> Iterator[str]:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif item is not None and item != "":
            yield _text(item)


def _lookup(value: Any, path: list[str]) -> Iterator[Any]:
    if not path:
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _lookup(item, path)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key.lower() == path[0]:
                yield from _lookup(item, path[1:])


def _any_like(names: Iterable[str], patterns: list[str] | None) -> bool:
    return patterns is None or any(
        fnmatchcase(name, pattern.lower()) for name in names for pattern in patterns
    )


class Policy(_Part):
    name: Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,79}$")]
    enabled: bool = True
    mode: PolicyMode = PolicyMode.MONITOR
    scope: Scope = Scope()
    conditions: Conditions = Conditions()
    action: PolicyAction
    message: Annotated[str, StringConstraints(max_length=500)] = ""

    @model_validator(mode="after")
    def _check(self) -> Self:
        if not self.scope.model_fields_set and not self.conditions.model_fields_set:
            raise ValueError('needs a scope or conditions. For every call, use tools: ["*"]')
        return self

    @property
    def enforces(self) -> bool:
        return (
            self.enabled
            and self.mode is PolicyMode.ENFORCE
            and self.action in (PolicyAction.BLOCK, PolicyAction.REQUIRE_APPROVAL)
        )

    @property
    def chained(self) -> bool:
        """Whether it looks at more than the one call. Older wrappers do not know this."""
        return self.conditions.after is not None or self.conditions.sends is not None

    def reads_that_count(self, call: Call) -> list[Note] | None:
        """What was read before, because of which this policy applies. None if it does not."""
        wanted = self.conditions.after or []
        holds = self.action in (PolicyAction.BLOCK, PolicyAction.REQUIRE_APPROVAL)
        found: dict[int, Note] = {}
        for after in wanted:
            fitting = [
                note
                for note in call.seen.notes
                if after.fits(note, unknown=holds, moment=call.moment)
            ]
            # Its own reading counts for tags alone: a server named in the policy did not answer.
            # And only if it surely sends, or each read through a server of which nobody has said
            # where it reaches would be held.
            alone = after.tags and not (after.servers or after.tools)
            if alone and call.sending.itself is Sends.LIKELY and call.own:
                fitting += [call.own] if after.fits(call.own, moment=call.moment) else []
            if not fitting and not (holds and (call.seen.lost or call.seen.unknown)):
                return None
            found |= {id(note): note for note in fitting}
        return sorted(found.values(), key=lambda note: note.ts, reverse=True)

    @property
    def digest(self) -> str:
        """Identifies what the policy does, apart from whether it is switched on."""
        content = self.model_dump(
            mode="json", exclude={"mode", "enabled", "message"}, exclude_none=True
        )
        return hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()

    def applies_to(self, call: Call) -> bool:
        scope, wanted = self.scope, self.conditions
        if not (
            _any_like(call.agent, scope.agents)
            and _any_like(call.server, scope.servers)
            and _any_like([call.tool.lower()], scope.tools)
            and (wanted.server_status is None or call.server_status in wanted.server_status)
            and (wanted.tool_state is None or call.tool_state in wanted.tool_state)
        ):
            return False
        for path, match in (wanted.arg_matches or {}).items():
            needs_hosts = bool(match.domain or match.not_domain)
            values = (
                leaf
                for item in _lookup(call.arguments, path.lower().split("."))
                for leaf in _leaves(item)
            )
            if not any(
                match.passes(v, (hosts(v) or hosts(v, bare=True)) if needs_hosts else [])
                for v in values
            ):
                return False
        if (where := wanted.destination) and not any(
            (not where.domain or in_domains(host, where.domain))
            and (not where.not_domain or not in_domains(host, where.not_domain))
            for host in call.destinations
        ):
            return False
        # What was read before is cheaper to look up than what the call sends.
        if wanted.after is not None and self.reads_that_count(call) is None:
            return False
        if wanted.sends is not None:
            least = Sends.LIKELY if wanted.sends is SendLevel.LIKELY else Sends.POSSIBLE
            holds = self.action in (PolicyAction.BLOCK, PolicyAction.REQUIRE_APPROVAL)
            if call.sending.level < least and not (holds and call.analysis[1]):
                return False
        if wanted.tags is not None or wanted.risks is not None:
            analysis, partial = call.analysis
            # What is too long to be searched could hold anything. Only blocking assumes it does.
            unknown = partial and self.action in (PolicyAction.BLOCK, PolicyAction.REQUIRE_APPROVAL)
            if wanted.tags is not None and not (unknown or _any_like(analysis.tags, wanted.tags)):
                return False
            rules = [
                signal.rule.removeprefix("GH-05.")
                for signal in analysis.signals
                if signal.class_code == "GH-05"
            ]
            if wanted.risks is not None and not (
                unknown or any(fnmatchcase(r, pattern) for r in rules for pattern in wanted.risks)
            ):
                return False
        return True


ALLOWED = Ruling(Decision.ALLOW)
MAX_EARLIER = 10


def _bind(need: ApprovalNeed, policies: list[Policy], call: Call) -> ApprovalNeed:
    """An approval covers exactly this call, after exactly these reads."""
    reads: dict[int, Note] = {}
    for policy in policies:
        reads |= {id(note): note for note in policy.reads_that_count(call) or []}
    notes = sorted(reads.values(), key=lambda note: note.ts, reverse=True)
    reason = need.reason
    if call.seen.unknown:
        reason += (
            " Gatehold cannot tell which window of the agent this is, so it may have read "
            "something sensitive before."
        )
    if call.seen.lost:
        reason += (
            " Gatehold cannot tell what the agent read before: its notes were changed or cannot "
            "be read."
        )
    about = [
        call.seen.window,
        call.seen.lost,
        sorted(call.server),
        call.tool,
        call.arguments,
        sorted({f"{note.server_id} {note.of[:16]}" for note in notes}),
    ]
    return replace(
        need,
        reason=reason,
        bound=call.digest(*about) if call.digest else None,
        sends_to=call.sending.to,
        earlier=tuple(note.earlier for note in notes[:MAX_EARLIER]),
    )


def decide(policies: Iterable[Policy], call: Call) -> Ruling:
    """Block wins over approval, approval over allow, and allow over alert. A policy in monitor
    mode that would have blocked the call, or held it for approval, raises an alert instead."""
    matching = [policy for policy in policies if policy.enabled and policy.applies_to(call)]
    enforced = [policy for policy in matching if policy.enforces]
    for policy in enforced:
        if policy.action is PolicyAction.BLOCK:
            message = policy.message or f"Gatehold blocked this call (policy: {policy.name})."
            return Ruling(Decision.BLOCK, policy.name, message)
    if enforced:
        # All of them: a person who sees one harmless reason would not look for another.
        reasons = [
            p.message or f"The policy {p.name} asks a person to approve it." for p in enforced
        ]
        first = enforced[0].name
        need = ApprovalNeed(" ".join(reasons), policy=first)
        if any(policy.conditions.after for policy in enforced):
            need = _bind(need, [p for p in enforced if p.conditions.after], call)
        return Ruling(Decision.ALLOW, first, approval=need)
    for action, decision in (
        (PolicyAction.BLOCK, Decision.ALERT),
        (PolicyAction.REQUIRE_APPROVAL, Decision.ALERT),
        (PolicyAction.ALLOW, Decision.ALLOW),
        (PolicyAction.ALERT, Decision.ALERT),
    ):
        for policy in matching:
            if policy.action is action:
                return Ruling(decision, policy.name)
    return ALLOWED


class PolicyError(ValueError):
    """The policies cannot be read. The message says why, for the person who wrote them."""


def parse(text: str | bytes) -> list[Policy]:
    """Read one policy or a list of them, as YAML or JSON."""
    try:
        data = yaml.safe_load(text)
    except (yaml.YAMLError, ValueError, RecursionError) as error:
        place = getattr(error, "problem_mark", None)
        where = f" at line {place.line + 1}" if place else ""
        raise PolicyError(f"not valid YAML{where}") from None
    items = data if isinstance(data, list) else [] if data is None else [data]
    policies = []
    for number, item in enumerate(items, 1):
        name = item.get("name") if isinstance(item, dict) else None
        try:
            policies.append(Policy.model_validate(item))
        except ValidationError as error:
            problems = "; ".join(
                f"{'.'.join(map(str, problem['loc'])) or 'policy'}: "
                f"{problem['msg'].removeprefix('Value error, ')}"
                for problem in error.errors(include_input=False, include_url=False)
            )
            raise PolicyError(f"{name or f'policy {number}'}: {problems}") from None
    names = [policy.name for policy in policies]
    if repeated := {name for name in names if names.count(name) > 1}:
        raise PolicyError(f"used more than once: {', '.join(sorted(repeated))}")
    return policies


def agent_names(name: str, kind: str, agent_id: str) -> frozenset[str]:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return frozenset({name.lower(), slug, kind, agent_id.lower()})
