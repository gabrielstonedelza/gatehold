"""Every rule of Code Guard by its id. Only the server needs all of them."""

from gatehold.codeguard import opinions, packages, scanners, scope
from gatehold.codeguard.content import code, hidden, manifests, pipeline
from gatehold.codeguard.rules import RULES, Rule

ALL: dict[str, Rule] = RULES | {
    rule.id: rule
    for module in (code, hidden, manifests, pipeline, packages, scope, scanners, opinions)
    for rule in module.RULES
}
