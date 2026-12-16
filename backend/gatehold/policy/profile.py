"""What one agent may do: its profile (addendum 01, A1).

A profile is a list of rules. The strictest rule that applies wins: deny before require_approval
before allow, whatever their order. A call that no rule allows is denied. Whether a denial blocks
depends on the profile's mode.
"""

import hashlib
import json
import posixpath
import re
from dataclasses import dataclass
from functools import cached_property
from typing import Annotated, Any, Self

import re2
import yaml
from pydantic import BeforeValidator, Field, StringConstraints, ValidationError, model_validator

from gatehold.control import Effect, ProfileMode
from gatehold.policy.destinations import hosts, in_domains
from gatehold.policy.model import (
    Call,
    PolicyError,
    Regex,
    Word,
    Words,
    _any_like,
    _as_list,
    _leaves,
    _lookup,
    _Part,
    _text,
)

MAX_RULES = 500
_STRICTEST_FIRST = {Effect.DENY: 0, Effect.REQUIRE_APPROVAL: 1, Effect.ALLOW: 2}
_DRIVE = re.compile(r"^[A-Za-z]:/")


class ProfileError(PolicyError):
    """The profile cannot be read. The message says why."""


def _under(value: str, prefixes: list[str]) -> bool:
    """Whether the path is inside one of the directories, after ``..`` is resolved. Relative
    paths are not: what they mean depends on where the server runs."""
    path = value.replace("\\", "/").removeprefix("file://")
    if not (path.startswith("/") or _DRIVE.match(path)):
        return False
    path = posixpath.normpath(path)
    for prefix in prefixes:
        base = posixpath.normpath(prefix.replace("\\", "/")).rstrip("/")
        if path == base or path.startswith(f"{base}/"):
            return True
    return False


class ArgRule(_Part):
    """Tests for the values of one argument. Every test that is given has to pass."""

    matches: Regex | None = None
    """A regular expression (RE2) that must be found in the value."""
    one_of: (
        Annotated[list[str | int | float | bool], BeforeValidator(_as_list), Field(min_length=1)]
        | None
    ) = None
    path_prefix: Words | None = None
    """Directories that the path must be in."""
    domain: Words | None = None
    """Domains that every web address or host name in the value must belong to."""
    max_length: Annotated[int, Field(ge=0)] | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("needs at least one test")
        return self

    @cached_property
    def _pattern(self) -> Any:
        return re2.compile(self.matches) if self.matches is not None else None

    def passes(self, value: str) -> bool:
        if self.max_length is not None and len(value) > self.max_length:
            return False
        if self.one_of is not None and value not in {_text(item) for item in self.one_of}:
            return False
        if self._pattern is not None and not self._pattern.search(value):
            return False
        if self.path_prefix is not None and not _under(value, self.path_prefix):
            return False
        if self.domain is not None:
            found = hosts(value) or hosts(value, bare=True)
            if not found or not all(in_domains(host, self.domain) for host in found):
                return False
        return True


class Rule(_Part):
    """Applies to calls of matching tools on a matching server. Conditions narrow that: an allow
    rule applies only if every value passes them, and a deny or approval rule if any value does.
    So a condition can never widen what is allowed."""

    id: str | None = None
    """Given by Gatehold when the rule is stored."""
    effect: Effect
    server: Annotated[str, StringConstraints(min_length=1, max_length=300)] = "*"
    """A server's name or id. Patterns may use ``*``, and case does not matter."""
    tools: Words = Field(default_factory=lambda: ["*"])
    args: dict[Word, ArgRule] | None = None
    """By argument name. ``message.to`` looks inside objects and lists."""
    data_scopes: Words | None = None
    """Only for deny and approval rules: applies if the call touches one of these."""
    destinations: Words | None = None
    """Domains. An allow rule allows sending only there; a deny rule denies sending there."""
    approval_timeout_s: Annotated[int, Field(ge=10, le=86_400)] | None = None

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.data_scopes is not None and self.effect is Effect.ALLOW:
            raise ValueError(
                "data_scopes only narrow deny and require_approval rules. To keep an agent away "
                "from data, deny it"
            )
        if self.approval_timeout_s is not None and self.effect is not Effect.REQUIRE_APPROVAL:
            raise ValueError("approval_timeout_s is only for require_approval rules")
        return self

    def applies_to(self, call: Call, scopes: dict[str, list[str]]) -> bool:
        if not (
            _any_like(call.server, [self.server]) and _any_like([call.tool.lower()], self.tools)
        ):
            return False
        every = self.effect is Effect.ALLOW
        for path, test in (self.args or {}).items():
            values = [
                leaf
                for item in _lookup(call.arguments, path.lower().split("."))
                for leaf in _leaves(item)
            ]
            # An allow rule allows only what it has seen pass: a missing argument is not allowed.
            if every and not values:
                return False
            results = (test.passes(value) for value in values)
            if not (all(results) if every else any(results)):
                return False
        if self.destinations is not None:
            inside = (in_domains(host, self.destinations) for host in call.destinations)
            if not (all(inside) if every else any(inside)):
                return False
        if self.data_scopes is not None:
            analysis, partial = call.analysis
            patterns = [pattern for scope in self.data_scopes for pattern in scopes.get(scope, [])]
            # Arguments too long to be searched completely could hold anything.
            if not (partial or _any_like(analysis.tags, patterns)):
                return False
        return True


def _fold_scopes(data: Any) -> Any:
    """``data_scopes_denied`` is a deny rule that comes before the others."""
    if isinstance(data, dict) and "data_scopes_denied" in data:
        data = dict(data)
        denied = data.pop("data_scopes_denied")
        rule = {"effect": "deny", "data_scopes": denied}
        data["rules"] = [rule, *(data.get("rules") or [])]
    return data


class Profile(_Part):
    agent: Word | None = None
    """In a file: the agent's name or id."""
    mode: ProfileMode = ProfileMode.LEARNING
    rules: Annotated[list[Rule], Field(max_length=MAX_RULES)] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _scopes(cls, data: Any) -> Any:
        return _fold_scopes(data)

    @cached_property
    def _strictest_first(self) -> list[Rule]:
        return sorted(self.rules, key=lambda rule: _STRICTEST_FIRST[rule.effect])

    def judge(self, call: Call, scopes: dict[str, list[str]]) -> "Verdict":
        for rule in self._strictest_first:
            if rule.applies_to(call, scopes):
                return Verdict(rule.effect, rule)
        return Verdict(Effect.DENY, None)

    @property
    def digest(self) -> str:
        """Identifies what the profile allows, apart from its mode."""
        rules = [
            rule.model_dump(mode="json", exclude_none=True, exclude={"id"}) for rule in self.rules
        ]
        return hashlib.sha256(json.dumps(rules, sort_keys=True).encode()).hexdigest()

    def unknown_scopes(self, scopes: dict[str, list[str]]) -> list[str]:
        named = {scope for rule in self.rules for scope in rule.data_scopes or []}
        return sorted(named - scopes.keys())


@dataclass(frozen=True)
class Verdict:
    effect: Effect
    rule: Rule | None
    """None if no rule allowed the call."""


def parse_profile(text: str | bytes) -> Profile:
    try:
        data = yaml.safe_load(text)
    except (yaml.YAMLError, ValueError, RecursionError) as error:
        place = getattr(error, "problem_mark", None)
        where = f" at line {place.line + 1}" if place else ""
        raise ProfileError(f"not valid YAML{where}") from None
    try:
        return Profile.model_validate(data if data is not None else {})
    except ValidationError as error:
        raise ProfileError(explain(error)) from None


def explain(error: ValidationError) -> str:
    return "; ".join(
        f"{'.'.join(map(str, problem['loc'])) or 'profile'}: "
        f"{problem['msg'].removeprefix('Value error, ')}"
        for problem in error.errors(include_input=False, include_url=False)
    )


def dump_profile(profile: Profile, agent: str) -> str:
    """As YAML, for a file under version control: without the ids that Gatehold gave."""
    content = profile.model_dump(mode="json", exclude_none=True, exclude={"agent"})
    for rule in content.get("rules", []):
        rule.pop("id", None)
    return yaml.safe_dump({"agent": agent, **content}, sort_keys=False, allow_unicode=True)
