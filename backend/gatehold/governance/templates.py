"""Profile templates (addendum 01, A14). Applying one makes a profile in learning mode."""

from functools import cache
from importlib import resources

import yaml
from pydantic import BaseModel, ConfigDict, Field

from gatehold.control import CapAction, CapMetric, CapScope, ProfileMode, RiskLevel
from gatehold.events import ClientType
from gatehold.policy.profile import Profile, Rule
from gatehold.store.models import UsageCap
from gatehold.store.store import Store

FALLBACK = "research-readonly"
"""The strictest, for an agent about which nothing is known."""


class CapAdvice(BaseModel):
    model_config = ConfigDict(extra="forbid")

    metric: CapMetric
    window_s: int = Field(ge=10)
    limit: int = Field(ge=1)


class SuitedFor(BaseModel):
    model_config = ConfigDict(extra="forbid")

    clients: list[ClientType]
    risk: list[RiskLevel]


class Template(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    description: str
    suited: SuitedFor = Field(alias="for")
    rules: list[Rule]
    caps: list[CapAdvice] = []

    @property
    def approvals(self) -> list[Rule]:
        """The calls that wait for a person."""
        return [rule for rule in self.rules if rule.effect.value == "require_approval"]


@cache
def templates() -> dict[str, Template]:
    text = resources.files("gatehold.governance").joinpath("templates.yaml").read_text("utf-8")
    return {
        key: Template.model_validate({"id": key, **value})
        for key, value in yaml.safe_load(text).items()
    }


def suggest(client: ClientType, risk: RiskLevel | None) -> str:
    """The template that fits the agent's client and the risk level in the register."""
    if risk is None:
        risk = RiskLevel.MEDIUM
    for template in templates().values():
        if client in template.suited.clients and risk in template.suited.risk:
            return template.id
    return FALLBACK


def apply(store: Store, agent_id: str, template_id: str, *, caps: bool, actor: str) -> Template:
    """A learning-mode profile from the template, replacing the agent's rules. With ``caps``, its
    recommended caps for this agent too, which only alert."""
    template = templates()[template_id]
    profile = Profile(mode=ProfileMode.LEARNING, rules=template.rules)
    store.profiles.put(agent_id, profile, actor=actor, template=template.id)
    if caps:
        for advice in template.caps:
            store.caps.put(
                UsageCap(
                    scope=CapScope.AGENT,
                    agent_id=agent_id,
                    metric=advice.metric,
                    window_s=advice.window_s,
                    limit=advice.limit,
                    action=CapAction.ALERT,
                ),
                actor=actor,
            )
    return template
