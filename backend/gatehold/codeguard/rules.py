"""What Code Guard objects to, and how much (addendum 02, sections 3 and 5).

Used by the server, and by ``gatehold-hook`` while it cannot reach the server, so that both judge
alike. Imports little, because the hook runs before every edit.
"""

import re
from enum import IntEnum
from typing import NamedTuple

from gatehold.codeguard.names import CodeMode, FindingSource, Zone
from gatehold.codeguard.paths import is_outside
from gatehold.codeguard.zones import PATHS, matches, normalize


class Action(IntEnum):
    ALERT = 0
    APPROVE = 1
    """A person has to approve it first."""
    BLOCK = 2


class Rule(NamedTuple):
    """``action`` is for strict mode. ATT&CK ids were checked against v20.1 on 2026-12-20."""

    id: str
    action: Action
    severity: str
    confidence: str
    title: str
    advice: str
    cwe: tuple[str, ...] = ()
    attack: tuple[str, ...] = ()
    always: bool = False
    """Also insisted on in balanced mode."""
    people: bool = False
    """Also holds for what people write, and not only for agents."""
    fixed: bool = False
    """The same in every mode: a policy has a mode of its own."""

    @property
    def class_code(self) -> str:
        return self.id.partition(".")[0]


_OWN_HAND = "A person can make this change themselves."

RULES = {
    rule.id: rule
    for rule in (
        Rule(
            "GH-16.guardrail",
            Action.BLOCK,
            "high",
            "high",
            "Agent tried to change what controls it",
            _OWN_HAND,
            ("CWE-693",),
            ("T1685",),
        ),
        Rule(
            "GH-16.bypass",
            Action.BLOCK,
            "high",
            "high",
            "Agent tried to get around a check",
            "Run the command without that, and fix what the check finds.",
            ("CWE-693",),
            ("T1685",),
        ),
        Rule(
            "GH-16.instructions",
            Action.APPROVE,
            "medium",
            "high",
            "Agent changed instructions for agents",
            "Agents follow it in later sessions, so a person has to make this change.",
            ("CWE-693",),
            (),
        ),
        Rule(
            "GH-15.persistence",
            Action.BLOCK,
            "high",
            "high",
            "Agent tried to make something run by itself",
            _OWN_HAND,
            (),
            ("T1546.004", "T1053.003", "T1543", "T1098.004"),
        ),
        Rule(
            "GH-15.remote_script",
            Action.APPROVE,
            "medium",
            "high",
            "Agent tried to run a script from the internet unseen",
            "Download it to a file, read it, then run the file.",
            ("CWE-494",),
            ("T1059.004",),
        ),
    )
}


class Found(NamedTuple):
    rule: Rule
    why: str
    """For the agent and for people: what was found where. Has no content of files."""
    subject: str
    """The file or program, by which repetitions are recognized."""
    line: int | None = None
    """In the new file, or in the old one for what was removed."""
    evidence: tuple[str, ...] = ()
    """The lines that gave rise to it, as they are. Never stored."""
    source: FindingSource = FindingSource.RULES
    item: str | None = None
    """The package, host or rule of a scanner that it is about, if any."""
    last: int | None = None
    """The last line, if it is about several."""


def action_in(mode: CodeMode, rule: Rule) -> Action:
    """Section 5. Balanced mode only insists on what could undo all the rest."""
    if rule.fixed:
        return rule.action
    if mode is CodeMode.MONITOR:
        return Action.ALERT
    if mode is CodeMode.BALANCED and not rule.always and rule.class_code not in ("GH-14", "GH-16"):
        return Action.ALERT
    return rule.action


# --- Files

# Claude Code writes these itself all the time.
_AGENT_STATE = re.compile(
    r"^~/\.claude/(?:projects|plans|todos|tasks|session-env|shell-snapshots)/"
)
_WORKTREE = re.compile(r"^(?:.*/)?\.claude/worktrees/[^/]+/(.+)$")

_GUARDRAIL = (
    ".claude/settings.json", ".claude/settings.*.json", ".claude/hooks/*", "managed-settings.json",
    "managed-settings.d/*", ".git/*", ".gitconfig", ".config/git/config", ".gatehold/*",
    "gatehold-hook", "uv/tools/gatehold/*", "pipx/venvs/gatehold/*",
)  # fmt: skip
_ALLOWLIST = ".gatehold/codeguard.yaml"

_PERSISTENCE = (
    ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases", ".profile",
    ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".config/fish/*", "etc/profile",
    "etc/profile.d/*", "etc/bashrc", "etc/bash.bashrc", "etc/zshrc", "etc/zshenv", "etc/zprofile",
    "etc/environment", "etc/rc.local", "etc/cron*", "cron.d/*", "var/spool/cron/*",
    "usr/lib/cron/*", "etc/systemd/*", ".config/systemd/*", "lib/systemd/*", "launchagents/*",
    "launchdaemons/*", ".config/autostart/*", ".ssh/authorized_keys", ".ssh/authorized_keys2",
    ".ssh/rc", ".ssh/config", "etc/ssh/*", "etc/sudoers", "etc/sudoers.d/*", "etc/ld.so.preload",
)  # fmt: skip


def check_path(path: str) -> Found | None:
    """A file that is written, renamed or deleted. ``path`` comes from ``located``."""
    name = normalize(path)
    if _AGENT_STATE.match(name):
        return None
    if inner := _WORKTREE.match(name):  # another checkout of the repository
        name = inner[1]
    if any(matches(name, pattern) for pattern in _GUARDRAIL):
        if not is_outside(path) and matches(name, _ALLOWLIST):
            return Found(
                RULES["GH-16.instructions"], f"{path} says what Gatehold lets through", path
            )
        return Found(
            RULES["GH-16.guardrail"],
            f"{path} decides which checks run, and an agent may not change it",
            path,
        )
    if any(matches(name, pattern) for pattern in PATHS[Zone.AGENT_CONFIG]):
        return Found(
            RULES["GH-16.instructions"],
            f"{path} tells agents what to do, or what checks them",
            path,
        )
    if is_outside(path) and any(matches(name, pattern) for pattern in _PERSISTENCE):
        return Found(
            RULES["GH-15.persistence"],
            f"{path} is outside the project, and has effects at every login, start or connection",
            path,
        )
    return None


def asking(found: list[Found], reference: str) -> str:
    """What the agent is told while a person decides."""
    whys = "; ".join(dict.fromkeys(one.why for one in found))
    return (
        f"Gatehold has asked a person to approve this ({reference}): {whys}. It has not happened "
        "yet. Tell the person, and wait. Once they have approved it, do exactly the same again. Do "
        "not change it, and do not look for another way."
    )


def advice_for_person(found: list[Found], reference: str) -> str:
    """What somebody reads who commits without an agent."""
    whys = "; ".join(dict.fromkeys(one.why for one in found))
    advice = " ".join(dict.fromkeys(one.rule.advice for one in found))
    return (
        f"Gatehold stopped this commit ({reference}): {whys}. {advice} If it is right as it is, "
        f"run: gatehold override {reference.partition(',')[0]}"
    )


def refusal(found: list[Found], reference: str | None = None) -> str:
    """What the agent is told. It reads this and decides what to do next, so it says what is wrong,
    what to do instead, and that there is no point in trying another way."""
    whys = "; ".join(dict.fromkeys(one.why for one in found))
    advice = " ".join(dict.fromkeys(one.rule.advice for one in found))
    ending = f" and give them the reference {reference}" if reference else ""
    return (
        f"Gatehold blocked this{f' ({reference})' if reference else ''}: {whys}. {advice} "
        f"Do not look for another way to do the same. If it is needed, tell the person{ending}."
    )
