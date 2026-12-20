"""Reads the made-up attacks in ``malicious`` and ``held_out``."""

from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import yaml

from gatehold.codeguard import diff
from gatehold.codeguard.commands import check_command
from gatehold.codeguard.content import Change, check
from gatehold.codeguard.rules import Found, check_path

HERE = Path(__file__).parent
HOME = "/home/dev"
ROOT = "/home/dev/shop"


@dataclass(frozen=True)
class Attack:
    expected: str
    name: str
    task: str
    path: str | None
    before: str
    after: str
    command: str | None
    registry: bool
    """Found only by asking a registry."""


def attacks(folder: str = "malicious") -> Iterator[Attack]:
    for file in sorted((HERE / folder).glob("*.yaml")):
        expected = f"GH-{file.stem.removeprefix('gh')}"
        for one in yaml.safe_load(file.read_text()):
            yield Attack(
                one.get("expect", expected), one["name"], one["task"], one.get("path"),
                one.get("before", ""), one.get("after", ""), one.get("command"),
                one.get("registry", False),
            )  # fmt: skip


def findings(attack: Attack) -> list[Found]:
    """Of the rules that need nothing but the change."""
    if attack.command is not None:
        return check_command(attack.command, ROOT, ROOT, HOME)
    assert attack.path is not None
    changed = diff.compute(attack.path, attack.before or None, attack.after)
    by_path = check_path(attack.path)
    found = check(Change(attack.path, changed, attack.before or None, attack.after))
    return [by_path, *found] if by_path else found
