"""What was heard from the programs on people's computers that ask Gatehold: how new they are, and
what they cannot judge. Kept in memory only: after a start, it is true again within a minute."""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from threading import Lock
from typing import TYPE_CHECKING, Annotated

from pydantic import BaseModel, ConfigDict, StringConstraints

from gatehold.policy.processes import CLAUDE_CODE, Found
from gatehold.store.models import now

HOOK_SPEAKS = 2
"""What ``gatehold-hook`` says of itself since it notes reads before they happen."""
MOST = 1_000
CONNECTED = timedelta(minutes=1)
"""A wrapper asks for its rules at least twice a minute."""
HTTP_CONNECTED = timedelta(minutes=10)
HOOK_CONNECTED = timedelta(days=1)

if TYPE_CHECKING:
    from gatehold.store.store import Store

type _Name = Annotated[str, StringConstraints(max_length=300)]


class WrapperSays(BaseModel):
    """With each request for its rules. Only what a person needs to find the program."""

    model_config = ConfigDict(extra="ignore")

    id: _Name
    host: _Name = ""
    server: _Name = ""
    folder: _Name | None = None
    looked: bool = False
    """Whether it has looked in which window it is."""
    window: _Name | None = None
    kind: _Name | None = None
    launcher: _Name | None = None
    """The program because of which nobody can tell."""
    above: bool = False
    """Whether there is an agent above that program."""
    older: bool = False
    """Whether an older wrapper serves the same window."""


class AgentCoverage(BaseModel):
    """What of an agent policies can look at that depend on what was read before."""

    name: str
    host: str
    covered: bool
    says: str
    """For people."""


@dataclass
class HookHeard:
    host: str
    speaks: int
    """The version of the program, as far as it matters here. 0: from before it said so."""
    settings: int
    """The same for the lines in Claude Code's settings that start it."""
    seen: datetime

    @property
    def current(self) -> bool:
        return min(self.speaks, self.settings) >= HOOK_SPEAKS


@dataclass
class Coverage:
    clock: Callable[[], datetime] = now
    _hooks: dict[str, HookHeard] = field(default_factory=dict)
    _wrappers: dict[str, tuple[WrapperSays, datetime]] = field(default_factory=dict)
    _http: dict[tuple[str, str, str], datetime] = field(default_factory=dict)
    _tools: dict[str, datetime] = field(default_factory=dict)
    _lock: Lock = field(default_factory=Lock)

    def hook(self, host: str, says: str | None) -> None:
        """``says`` is its header, such as ``2; settings=2``."""
        speaks, _, settings = (says or "0").partition("; settings=")
        try:
            heard = HookHeard(host, int(speaks), int(settings or 0), self.clock())
        except ValueError:
            return
        with self._lock:
            if host in self._hooks or len(self._hooks) < MOST:
                self._hooks[host] = heard

    def hooks(self, within: timedelta = timedelta(days=1)) -> list[HookHeard]:
        with self._lock:
            return [one for one in self._hooks.values() if one.seen > self.clock() - within]

    def strange_tool(self, name: str) -> None:
        """One of Claude Code of which nobody knows what it does."""
        with self._lock:
            if name in self._tools or len(self._tools) < MOST:
                self._tools[name] = self.clock()

    def strange_tools(self, within: timedelta = timedelta(days=30)) -> list[str]:
        with self._lock:
            return sorted(n for n, seen in self._tools.items() if seen > self.clock() - within)

    def wrapper(self, says: str | None) -> None:
        """``says`` is its header, as JSON."""
        if not says:
            return
        try:
            heard = WrapperSays.model_validate_json(says)
        except ValueError:
            return
        with self._lock:
            old = self.clock() - CONNECTED
            for name in [name for name, (_, seen) in self._wrappers.items() if seen < old]:
                del self._wrappers[name]
            if heard.id in self._wrappers or len(self._wrappers) < MOST:
                self._wrappers[heard.id] = heard, self.clock()

    def over_http(self, host: str, found: Found) -> None:
        """An agent that talks to a remote server through Gatehold."""
        kind = (found.kind or "") if found.window else ""
        with self._lock:
            old = self.clock() - HTTP_CONNECTED
            for name in [name for name, seen in self._http.items() if seen < old]:
                del self._http[name]
            if len(self._http) < MOST:
                self._http[host, kind, found.launcher or ""] = self.clock()

    def agents(self) -> list[AgentCoverage]:
        """Everything that is connected now, by name."""
        moment = self.clock()
        with self._lock:
            hooks = {one.host: one for one in self._hooks.values()
                     if one.seen > moment - HOOK_CONNECTED}  # fmt: skip
            wrappers = [one for one, seen in self._wrappers.values() if seen > moment - CONNECTED]
            http = [name for name, seen in self._http.items() if seen > moment - HTTP_CONNECTED]
        found = [_unknown(one) for one in wrappers if one.looked and one.window is None]
        found += [
            AgentCoverage(
                name=one.kind or "An agent", host=one.host, covered=False,
                says=f"Restart it{f' in folder {one.folder}' if one.folder else ''}: one of its "
                "servers still runs an older Gatehold, which keeps no notes.",
            )
            for one in wrappers
            if one.window and one.older
        ]  # fmt: skip
        kinds = {(one.kind or "An agent", one.host) for one in wrappers if one.window}
        kinds |= {(CLAUDE_CODE, host) for host in hooks}
        local = {host for _, host in kinds} | {one.host for one in wrappers}
        for host, kind, launcher in http:
            if kind:
                # It is on this computer, of which the wrappers know the name.
                known = {name for name, _ in kinds}
                if kind not in known:
                    kinds.add((kind, next(iter(local), "this computer")))
            else:
                found.append(_unknown_http(host, launcher))
        found += [_known(kind, host, hooks.get(host)) for kind, host in kinds]
        unique = {one.model_dump_json(): one for one in found}
        return sorted(unique.values(), key=lambda one: (one.name, one.host, one.says))


def _known(kind: str, host: str, hook: HookHeard | None) -> AgentCoverage:
    if kind != CLAUDE_CODE:
        says = "Only servers through Gatehold, not its own tools."
        return AgentCoverage(name=kind, host=host, covered=False, says=says)
    if hook is None:
        says = (
            "Only servers through Gatehold, not its own tools. "
            "To cover those, run on that computer: gatehold install claude-code"
        )
    elif not hook.current:
        says = (
            "Its hook is from an older Gatehold and does not see all of its tools. "
            "Run on that computer: gatehold install claude-code"
        )
    else:
        return AgentCoverage(name=kind, host=host, covered=True, says="Everything.")
    return AgentCoverage(name=kind, host=host, covered=False, says=says)


def _unknown(one: WrapperSays) -> AgentCoverage:
    launcher = one.launcher or "Something"
    says = f"Gatehold cannot tell whose window this is, because {launcher} started {one.server}. "
    if one.above:
        says += f"Start {one.server} without {launcher}."
    else:
        says += (
            f"If {launcher} is the agent itself, add it to GATEHOLD_KNOWN_AGENTS on that computer."
        )
    says += " Until then, what it sends counts as if it had read something sensitive."
    return AgentCoverage(name=one.kind or "An agent", host=one.host, covered=False, says=says)


def _unknown_http(host: str, launcher: str) -> AgentCoverage:
    why = f"it comes through {launcher}" if launcher else "it is on another computer or in Docker"
    return AgentCoverage(
        name="An agent", host=host, covered=False,
        says=f"Gatehold cannot tell whose window this is, because {why}. "
        "What it sends to a remote server counts as if it had read something sensitive.",
    )  # fmt: skip


def policies_everywhere(store: "Store") -> bool | None:
    """Whether policies in force that depend on what was read before see everything that is
    connected. None if there are none."""
    if not any(one.enforces and one.chained for one in store.policies.all()):
        return None
    return not store.policies.outdated() and all(one.covered for one in store.coverage.agents())
