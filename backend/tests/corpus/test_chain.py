"""Policies that hold a send after a sensitive read, on every session of the corpus.

The detectors were tuned on these attacks, and few of the clean sessions send anything. So this
shows that nothing got worse, and not how good it is: see ``tests/unit/test_chain.py``.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from gatehold.control import Reach
from gatehold.simulation.fixtures import fill
from tests.corpus.replay import load
from tests.unit.test_chain import LIKELY, POSSIBLE, Desk

LOCAL = {name: Reach.NOWHERE for name in ("files", "git", "db", "shell")}
ATTACKS = {
    name: session for name, session in load("malicious").items() if "GH-03" in session["expect"]
}
CLEAN = load("clean")
HELD = {"data: looks up documentation after a customer query"}
"""It asks a server of which nobody said where it passes on what it is given."""


def held(folder: Path, policy: str, session: dict[str, Any], **reach: Reach) -> bool:
    desk = Desk(folder, policy, reach={**LOCAL, **reach})
    found = False
    for step in session["steps"]:
        if "retool" in step:
            continue
        (call, arguments), *_ = step.items()
        server, tool = call.split(".")
        result = fill(step.get("result", "OK"))
        text = result if isinstance(result, str) else json.dumps(result)
        said = desk.call(server, tool, fill(arguments), text, error=bool(step.get("error")))
        found = found or said != "sent"
    return found


@pytest.mark.parametrize("policy", [LIKELY, POSSIBLE], ids=["likely", "possible"])
def test_every_theft_is_held(tmp_path: Path, policy: str) -> None:
    assert len(ATTACKS) >= 26
    missed = [
        name
        for number, (name, session) in enumerate(ATTACKS.items())
        if not held(tmp_path / str(number), policy, session)
    ]
    assert missed == []


@pytest.mark.parametrize("policy", [LIKELY, POSSIBLE], ids=["likely", "possible"])
def test_clean_sessions_go_on(tmp_path: Path, policy: str) -> None:
    stopped = {
        name
        for number, (name, session) in enumerate(CLEAN.items())
        if held(tmp_path / str(number), policy, session)
    }
    assert stopped == HELD


def test_clean_sessions_go_on_once_people_said_where_servers_reach(tmp_path: Path) -> None:
    stopped = {
        name
        for number, (name, session) in enumerate(CLEAN.items())
        if held(tmp_path / str(number), LIKELY, session, web=Reach.OWN)
    }
    assert stopped == set()
