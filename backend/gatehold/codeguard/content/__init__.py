"""Rules that read the lines of a change (addendum 02, section 4.1). Run in the server only.

They know how such changes usually look, and nothing more: code can do anything in endless ways.
Each rule is tried on real commits and on made-up attacks, see ``tests/corpus/code``.
"""

from gatehold.codeguard.content.change import Change
from gatehold.codeguard.content.code import check_code
from gatehold.codeguard.content.hidden import TOO_LARGE, check_hidden
from gatehold.codeguard.content.manifests import check_manifests, is_manifest
from gatehold.codeguard.content.pipeline import check_pipeline
from gatehold.codeguard.rules import Found

MOST = 40
"""Findings per file. A generated file can have thousands of the same."""

__all__ = ["Budget", "Change", "check"]


class Budget:
    """How many lines are read of everything in one report. A hook waits for this, and agents that
    set up a project commit it all at once."""

    def __init__(self, lines: int = 10_000) -> None:
        self._left = lines
        self._told = False

    def check(self, change: Change) -> list[Found]:
        count = len(change.diff.added)
        if count <= self._left:
            self._left -= count
            return check(change)
        if is_manifest(change.path):
            return list(check_manifests(change))[:MOST]
        if self._told or not change.language:
            return []
        # Once, and not for each of a thousand files.
        self._told = True
        return [change.found(TOO_LARGE, "there is more code than can be checked at once")]


def check(change: Change) -> list[Found]:
    """The worst first, and each rule once per line."""
    found: dict[tuple[str, int | None], Found] = {}
    for checked in (check_hidden, check_code, check_pipeline, check_manifests):
        for one in checked(change):
            found.setdefault((one.rule.id, one.line), one)
    return sorted(found.values(), key=lambda one: -one.rule.action)[:MOST]
