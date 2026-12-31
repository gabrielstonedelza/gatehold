"""Judges what an agent does with its own tools by policies that look at what it read before
(``after``) and at whether a call sends something (``sends``).

The server does this, and ``gatehold-hook`` alone if it cannot reach the server.
"""

import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from gatehold.codeguard.notes import SERVER
from gatehold.codeguard.rules import Action, Found, Rule
from gatehold.control import Reach
from gatehold.engine.analyze import Analyzer, strings
from gatehold.engine.flow import Sending
from gatehold.events import Decision, Ruling, ServerStatus
from gatehold.policy.model import Call, Policy, ToolState, decide
from gatehold.policy.window import Note, Seen
from gatehold.proxy.redact import Redactor

SENDERS = ("Bash", "WebFetch", "WebSearch")
"""Tools of Claude Code that can carry something outside."""
RULE = Rule(
    "GH-03.policy",
    Action.BLOCK,
    "high",
    "medium",
    "A policy objects to what an agent sends",
    "Go on without sending this.",
    fixed=True,
)


def learned(
    analyzer: Analyzer, tool: str, given: Any, text: str, *, failed: bool
) -> tuple[list[str], bool] | None:
    """The tags of what a tool told the agent, and whether that was too long to be searched. None
    if it only said that there is nothing."""
    flow = analyzer.flow
    found, partial = flow.answered([text])
    if failed and not found and flow.only_failed({"error": {"message": text}}):
        return None
    return sorted(flow.reads(tool, given, local=True) | flow.outside(tool, given) | found), partial


def as_call(
    analyzer: Analyzer,
    tool: str,
    given: Any,
    seen: Seen,
    agent: frozenset[str],
    digest: Callable[..., str] | None = None,
) -> Call:
    def examine() -> tuple[Any, bool]:
        redactor = Redactor()
        analysis = analyzer.request("", tool, redactor.value(given), redactor)
        analysis.tags = [*redactor.tags, *analysis.tags]
        return analysis, redactor.partial

    def itself() -> Note | None:
        tags = analyzer.flow.reads(tool, given, local=True)
        of = digest(tool, given) if digest else ""
        return Note(time.time(), SERVER, SERVER, tool, tuple(sorted(tags)), of) if tags else None

    def send() -> Sending:
        # A command says itself where it reaches. The web is outside.
        reach = Reach.NOWHERE if tool == "Bash" else Reach.OUTSIDE
        return analyzer.flow.sending(tool, given, reach, call.analysis[0])

    call = Call(
        agent=agent,
        server=frozenset({SERVER}),
        tool=tool,
        arguments=given,
        server_status=ServerStatus.APPROVED,
        tool_state=ToolState.APPROVED,
        examine=examine,
        look_back=lambda: seen,
        itself=itself,
        send=send,
        digest=digest,
    )
    return call


def judge(policies: Iterable[Policy], call: Call) -> Ruling:
    """Only by policies that are made for this: ``tools: "*"`` never meant these tools before."""
    return decide([policy for policy in policies if policy.chained], call)


def objection(ruling: Ruling, call: Call) -> Found | None:
    """As Code Guard records it."""
    if ruling.policy is None or (ruling.decision is Decision.ALLOW and ruling.approval is None):
        return None
    if ruling.approval:
        action, why = Action.APPROVE, ruling.approval.reason
    elif ruling.decision is Decision.BLOCK:
        action, why = Action.BLOCK, ruling.message
    else:
        action, why = Action.ALERT, f"the policy {ruling.policy} reports it"
    to = ", ".join(call.sending.to[:3])
    return Found(RULE._replace(action=action), why.rstrip("."), to or call.tool, item=ruling.policy)


PROTECTED = Found(
    RULE._replace(advice="Leave the notes as they are."),
    "it names the folder where Gatehold keeps notes",
    "notes",
)


def names_folder(given: Any, folder: str) -> bool:
    home = str(Path.home())
    names = [folder]
    if folder.startswith(home + "/"):
        names += [sign + folder[len(home) :] for sign in ("~", "$HOME", "${HOME}")]
    return bool(folder) and any(name in text for _, text in strings(given) for name in names)
