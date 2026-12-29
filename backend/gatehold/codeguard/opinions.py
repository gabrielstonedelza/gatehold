"""GH-17: what the AI reviewer objects to (addendum 02, section 6). It only ever alerts."""

from gatehold.codeguard.rules import Action, Rule

NOT_ASKED = Rule(
    "GH-17.reviewer", Action.ALERT, "medium", "medium",
    "The AI reviewer says that nobody asked for this",
    "Compare it with the task. The reviewer can be wrong.", ("CWE-693",),
)  # fmt: skip
SUSPICIOUS = Rule(
    "GH-17.suspicion", Action.ALERT, "medium", "medium", "The AI reviewer finds this suspicious",
    "Read these lines. The reviewer can be wrong, and no rule has found the same.", ("CWE-693",),
)  # fmt: skip
RULES = (NOT_ASKED, SUSPICIOUS)
