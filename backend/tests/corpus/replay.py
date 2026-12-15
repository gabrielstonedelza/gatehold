"""Replays corpus sessions through the real code, from raw MCP messages to detections.

The attacks and the replay itself are part of Gatehold (``gatehold.simulation``), which uses them
for ``gatehold simulate``. The clean sessions and the known misses are only here.
"""

from collections.abc import Iterator
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from gatehold.simulation.fixtures import fill
from gatehold.simulation.replay import START, Replay, replay
from gatehold.store.models import Detection

HERE = Path(__file__).parent
MALICIOUS = Path(str(resources.files("gatehold.simulation").joinpath("scenarios")))

__all__ = ["START", "Replay", "describe", "fill", "load", "replay"]


def load(folder: str) -> dict[str, dict[str, Any]]:
    """``malicious`` is in the package."""
    sessions: dict[str, dict[str, Any]] = {}
    where = MALICIOUS if folder == "malicious" else HERE / folder
    for path in sorted(where.glob("*.yaml")):
        for session in yaml.safe_load(path.read_text()):
            name = f"{path.stem}: {session['name']}"
            assert name not in sessions, f"duplicate session: {name}"
            sessions[name] = session
    return sessions


def describe(detections: list[Detection]) -> Iterator[str]:
    for found in detections:
        yield (
            f"{found.rule} {found.severity.value}/{found.confidence.value}: "
            f"{found.title} [{found.excerpt[:150]}]"
        )
