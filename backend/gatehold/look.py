"""How the console looks: GATEHOLD_THEMES.md, sections 3 and 4."""

import json
from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Self


class Theme(StrEnum):
    ULTRAVIOLET = "ultraviolet"
    PHANTOM = "phantom"
    ICEGRID = "icegrid"
    VENOM = "venom"


class Shade(StrEnum):
    DARK = "dark"
    LIGHT = "light"
    SYSTEM = "system"
    """As the computer of whoever looks is set."""


class Effects(StrEnum):
    FULL = "full"
    REDUCED = "reduced"
    OFF = "off"


@dataclass(frozen=True)
class Look:
    theme: Theme = Theme.ULTRAVIOLET
    shade: Shade = Shade.DARK
    effects: Effects = Effects.FULL

    def dumps(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def loads(cls, text: str | None) -> Self | None:
        """``None`` if there is none, or one that this version does not know."""
        try:
            stored = json.loads(text or "")
            return cls(Theme(stored["theme"]), Shade(stored["shade"]), Effects(stored["effects"]))
        except (ValueError, TypeError, KeyError):
            return None
