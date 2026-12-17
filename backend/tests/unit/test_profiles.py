"""Agent profiles and tool approval as the guard applies them (addendum 01, 3.0, A1, A2)."""

import json
from typing import Any

import pytest

from gatehold.control import Effect, ProfileMode, ToolApprovalMode
from gatehold.engine.analyze import Analysis
from gatehold.events import Decision, ServerStatus, Transport
from gatehold.policy.guard import Guard, Snapshot, ToolHashes
from gatehold.policy.model import Call, ToolState, parse
from gatehold.policy.profile import (
    Profile,
    ProfileError,
    Rule,
    dump_profile,
    parse_profile,
)
from gatehold.proxy.conversation import Conversation, definition_hash

SCOPES = {"secrets": ["secret:*", "source:env_file"], "hr": ["source:personnel_finance"]}
EXAMPLE = """
agent: support-copilot
mode: enforce
rules:
  - effect: allow
    server: zendesk
    tools: ["get_ticket", "search_tickets", "add_internal_note"]
  - effect: require_approval
    server: zendesk
    tools: ["reply_to_customer"]
  - effect: deny
    server: "*"
    tools: ["*send_email*", "*delete*"]
data_scopes_denied: [secrets, hr, finance]
"""


def call(
    tool: str, arguments: Any = None, server: str = "zendesk", tags: list[str] | None = None
) -> Call:
    found = Analysis()
    found.tags = tags or []
    return Call(
        agent=frozenset({"support-copilot"}),
        server=frozenset({server, f"{server}-id"}),
        tool=tool,
        arguments=arguments or {},
        server_status=ServerStatus.APPROVED,
        tool_state=ToolState.APPROVED,
        examine=lambda: (found, False),
    )


def judge(profile: Profile, one: Call) -> tuple[Effect, str | None]:
    verdict = profile.judge(one, SCOPES)
    return verdict.effect, verdict.rule.id if verdict.rule else None


# --- The profile itself


def test_the_example_from_the_addendum() -> None:
    profile = parse_profile(EXAMPLE)
    assert profile.agent == "support-copilot" and profile.mode is ProfileMode.ENFORCE
    assert judge(profile, call("get_ticket"))[0] is Effect.ALLOW
    assert judge(profile, call("reply_to_customer"))[0] is Effect.REQUIRE_APPROVAL
    # Not in the profile, so denied, on any server.
    assert judge(profile, call("close_ticket"))[0] is Effect.DENY
    assert judge(profile, call("get_ticket", server="jira"))[0] is Effect.DENY
    # Deny wins over allow, whatever the order.
    assert judge(profile, call("search_tickets", tags=["secret:aws"]))[0] is Effect.DENY
    assert judge(profile, call("get_ticket", tags=["source:env_file"]))[0] is Effect.DENY
    assert judge(profile, call("get_ticket", tags=["sink:email"]))[0] is Effect.ALLOW


def test_the_strictest_rule_wins_whatever_the_order() -> None:
    allow = {"effect": "allow", "tools": ["*"]}
    ask = {"effect": "require_approval", "tools": ["pay*"]}
    deny = {"effect": "deny", "tools": ["pay_all"]}
    for rules in ([allow, ask, deny], [deny, ask, allow], [ask, allow, deny]):
        profile = Profile(rules=rules)
        assert judge(profile, call("pay_all"))[0] is Effect.DENY
        assert judge(profile, call("pay_one"))[0] is Effect.REQUIRE_APPROVAL
        assert judge(profile, call("look"))[0] is Effect.ALLOW


def test_nothing_allowed_is_denied() -> None:
    assert judge(Profile(), call("anything")) == (Effect.DENY, None)


def test_conditions_narrow_an_allow_rule_for_every_value() -> None:
    profile = Profile(
        rules=[
            {
                "effect": "allow",
                "tools": ["read_file"],
                "args": {"path": {"path_prefix": ["/srv/tickets"]}},
            }
        ]
    )
    allowed = [
        {"path": "/srv/tickets/1.txt"},
        {"path": "/srv/tickets"},
        {"path": ["/srv/tickets/a"]},
    ]
    for arguments in allowed:
        assert judge(profile, call("read_file", arguments))[0] is Effect.ALLOW, arguments
    refused = [
        {"path": "/srv/tickets/../../etc/passwd"},
        {"path": "/srv/ticketsx/1"},
        {"path": "tickets/1"},  # relative: depends on where the server runs
        {"path": ["/srv/tickets/a", "/etc/passwd"]},
        {},  # left out: the server might default it to anywhere
        {"path": []},
        {"other": "/srv/tickets/1.txt"},
    ]
    for arguments in refused:
        assert judge(profile, call("read_file", arguments))[0] is Effect.DENY, arguments


def test_conditions_narrow_a_deny_rule_for_any_value() -> None:
    profile = Profile(
        rules=[
            {"effect": "allow", "tools": ["fetch"]},
            {"effect": "deny", "tools": ["fetch"], "args": {"url": {"domain": ["*.evil.example"]}}},
        ]
    )
    assert judge(profile, call("fetch", {"url": "https://docs.example/x"}))[0] is Effect.ALLOW
    urls = {"url": ["https://docs.example", "https://a.evil.example/"]}
    assert judge(profile, call("fetch", urls))[0] is Effect.DENY


@pytest.mark.parametrize(
    ("test", "good", "bad"),
    [
        ({"matches": "^[0-9]+$"}, "123", "12a"),
        ({"one_of": ["open", 3]}, "open", "closed"),
        ({"one_of": ["open", 3]}, 3, 4),
        ({"max_length": 3}, "abc", "abcd"),
        ({"domain": ["*.example.com"]}, "https://api.example.com/x", "https://example.org"),
        ({"path_prefix": ["C:/data"]}, "C:\\data\\x.txt", "C:\\other"),
    ],
)
def test_each_kind_of_condition(test: dict[str, Any], good: Any, bad: Any) -> None:
    profile = Profile(rules=[{"effect": "allow", "tools": ["t"], "args": {"a": test}}])
    assert judge(profile, call("t", {"a": good}))[0] is Effect.ALLOW
    assert judge(profile, call("t", {"a": bad}))[0] is Effect.DENY


def test_destinations() -> None:
    profile = Profile(
        rules=[
            {"effect": "allow", "tools": ["post"], "destinations": ["*.example.com", "example.com"]}
        ]
    )
    assert judge(profile, call("post", {"to": "https://hooks.example.com/1"}))[0] is Effect.ALLOW
    assert judge(profile, call("post", {"text": "nothing leaves"}))[0] is Effect.ALLOW
    assert judge(profile, call("post", {"to": "https://webhook.site/1"}))[0] is Effect.DENY


def test_what_is_refused_when_written() -> None:
    with pytest.raises(ProfileError, match="data_scopes only narrow deny"):
        parse_profile("rules: [{effect: allow, data_scopes: [hr]}]")
    with pytest.raises(ProfileError, match="approval_timeout_s is only"):
        parse_profile("rules: [{effect: deny, approval_timeout_s: 60}]")
    with pytest.raises(ProfileError, match=r"rules\.0\.tool"):
        parse_profile("rules: [{effect: allow, tool: [x]}]")
    with pytest.raises(ProfileError, match="not a valid RE2"):
        parse_profile("rules: [{effect: allow, args: {a: {matches: '(?<=x)'}}}]")
    with pytest.raises(ProfileError, match="not valid YAML at line 1"):
        parse_profile("rules: [")
    assert Profile(rules=[{"effect": "deny", "data_scopes": ["payroll"]}]).unknown_scopes(
        SCOPES
    ) == ["payroll"]


def test_files_come_back_as_they_were_written() -> None:
    profile = parse_profile(EXAMPLE)
    again = parse_profile(dump_profile(profile, "support-copilot"))
    assert again == profile
    assert again.digest == profile.digest
    assert again.model_copy(update={"mode": ProfileMode.LEARNING}).digest == profile.digest


# --- In the guard


def conversation(name: str = "support-copilot") -> Conversation:
    return Conversation(
        server_id="zendesk-id",
        server_name="zendesk",
        transport=Transport.STDIO,
        target="run",
        host="h",
        client_name=name,
    )


def message(tool: str, request_id: Any = 1, arguments: Any = None) -> bytes:
    params = {"name": tool, "arguments": arguments or {}}
    return json.dumps(
        {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": params}
    ).encode()


def snapshot(
    mode: ProfileMode | None = ProfileMode.ENFORCE,
    approval: ToolApprovalMode = ToolApprovalMode.OFF,
    policies: str = "",
    known: dict[str, ToolHashes] | None = None,
) -> Snapshot:
    agent = conversation().agent_id
    profile = parse_profile(EXAMPLE).model_copy(update={"mode": mode})
    rules = [rule.model_copy(update={"id": f"rule-{n}"}) for n, rule in enumerate(profile.rules)]
    return Snapshot(
        policies=parse(policies) if policies else [],
        server_status=ServerStatus.APPROVED,
        tools=known or {},
        tool_approval=approval,
        profiles={agent: profile.model_copy(update={"rules": rules})} if mode else {},
        scopes=SCOPES,
    )


def decide(state: Snapshot, raw: bytes, who: Conversation | None = None) -> Any:
    check = Guard(lambda _: state, "auto").check(raw, who or conversation())
    (ruling,) = check.rulings
    return check, ruling


def test_an_enforced_profile_blocks_what_it_does_not_allow() -> None:
    check, ruling = decide(snapshot(), message("close_ticket", "x"))
    assert check.blocked and ruling.decision is Decision.BLOCK
    assert (ruling.profile_decision, ruling.matched_rule_id) == ("deny", None)
    error = json.loads(check.reply or b"")["error"]
    assert error["message"].startswith(
        "Gatehold blocked this call: the profile of 'support-copilot' does not allow "
        "'close_ticket' on 'zendesk'. Reference: "
    )
    assert error["data"] == {"ref": ruling.ref}

    check, ruling = decide(snapshot(), message("delete_ticket"))
    assert check.blocked and ruling.matched_rule_id == "rule-3"
    assert json.loads(check.reply or b"")["error"]["data"]["rule"] == "rule-3"

    check, ruling = decide(snapshot(), message("get_ticket"))
    assert not check.blocked and ruling.decision is Decision.ALLOW
    assert (ruling.profile_decision, ruling.matched_rule_id) == ("allow", "rule-1")

    check, ruling = decide(snapshot(), message("reply_to_customer"))
    # Held until a person decides, not refused.
    assert not check.blocked and ruling.profile_decision == "require_approval"
    assert check.held is ruling and ruling.approval is not None
    assert "asks a person to approve 'reply_to_customer'" in ruling.approval.reason


def test_learning_records_and_monitor_alerts() -> None:
    check, ruling = decide(snapshot(ProfileMode.LEARNING), message("close_ticket"))
    assert not check.blocked and ruling.decision is Decision.ALLOW
    assert ruling.profile_decision == "deny"
    check, ruling = decide(snapshot(ProfileMode.MONITOR), message("close_ticket"))
    assert not check.blocked and ruling.decision is Decision.ALERT
    check, ruling = decide(snapshot(ProfileMode.MONITOR), message("get_ticket"))
    assert ruling.decision is Decision.ALLOW


def test_profiles_are_per_agent() -> None:
    check, ruling = decide(snapshot(), message("close_ticket"), conversation("someone-else"))
    assert not check.blocked and ruling.profile_decision is None


def test_policies_still_apply_after_the_profile() -> None:
    no_notes = "{name: no-notes, mode: enforce, action: block, scope: {tools: add_internal_note}}"
    check, ruling = decide(snapshot(policies=no_notes), message("add_internal_note"))
    assert check.blocked and ruling.policy == "no-notes" and ruling.profile_decision == "allow"


def test_secrets_in_arguments_count_as_their_data_scope() -> None:
    secret = {"text": "key AKIAQ3ZL7WPB8DK2MXNR"}
    check, ruling = decide(snapshot(), message("add_internal_note", arguments=secret))
    assert check.blocked and ruling.matched_rule_id == "rule-0"


def tools(**states: str) -> dict[str, ToolHashes]:
    """The current definition of each tool, which the agent was told, in the given state."""
    found = {}
    for name, state in states.items():
        current = definition_hash(listed(name))
        found[name] = ToolHashes(
            current=current,
            approved=current if state == "approved" else None,
            rejected=[current] if state == "rejected" else [],
        )
    return found


def listed(name: str) -> dict[str, Any]:
    return {"name": name, "description": name, "inputSchema": {"type": "object"}}


@pytest.mark.parametrize("state", ["pending", "rejected"])
def test_unapproved_tools_are_blocked_when_enforced(state: str) -> None:
    known = tools(get_ticket=state)
    check, ruling = decide(
        snapshot(None, ToolApprovalMode.ENFORCE, known=known), message("get_ticket")
    )
    assert check.blocked and ruling.tags == (f"tool:{state}",)
    why = "an administrator rejected it" if state == "rejected" else "waits for an administrator"
    assert why in ruling.message
    check, ruling = decide(
        snapshot(None, ToolApprovalMode.MONITOR, known=known), message("get_ticket")
    )
    assert not check.blocked and ruling.decision is Decision.ALERT
    # With nothing to check, nothing is: the call passes without a ruling.
    off = snapshot(None, ToolApprovalMode.OFF, known=known)
    assert Guard(lambda _: off, "auto").check(message("get_ticket"), conversation()).rulings == ()
    # A tool the server never listed waits, too.
    check, _ = decide(snapshot(None, ToolApprovalMode.ENFORCE), message("unheard_of"))
    assert check.blocked


def test_approved_tools_pass_and_changes_wait_again() -> None:
    known = tools(get_ticket="approved")
    state = snapshot(None, ToolApprovalMode.ENFORCE, known=known)
    check, ruling = decide(state, message("get_ticket"))
    assert not check.blocked and ruling.tags == ()
    # The server told this agent something else than was approved.
    who = conversation()
    who.listed["get_ticket"] = "something else"
    check, _ = decide(state, message("get_ticket"), who)
    assert check.blocked


def test_agents_are_not_told_about_tools_they_may_not_use() -> None:
    known = tools(get_ticket="approved", search_tickets="pending", close_ticket="rejected")
    guard = Guard(lambda _: snapshot(None, ToolApprovalMode.ENFORCE, known=known), "auto")
    who = conversation()
    ask = json.dumps({"jsonrpc": "2.0", "id": "l", "method": "tools/list"}).encode()
    assert not guard.check(ask, who).blocked
    offered = [listed("get_ticket"), listed("search_tickets"), listed("close_ticket")]
    changed = listed("get_ticket") | {"description": "now does more"}
    answer: dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": "l",
        "result": {"tools": offered, "nextCursor": "c"},
    }
    told = json.loads(guard.answer(json.dumps(answer).encode() + b"\n", who))
    assert told["result"] == {"tools": [listed("get_ticket")], "nextCursor": "c"}
    # Only answers to that request, and only once.
    again = json.dumps(answer).encode()
    assert guard.answer(again, who) == again
    guard.check(ask, who)
    answer["result"]["tools"] = [changed]
    assert json.loads(guard.answer(json.dumps(answer).encode(), who))["result"]["tools"] == []

    # Not when tool approval only monitors.
    relaxed = Guard(lambda _: snapshot(None, ToolApprovalMode.MONITOR, known=known), "auto")
    relaxed.check(ask, who)
    assert relaxed.answer(json.dumps(answer).encode(), who) == json.dumps(answer).encode()


def test_the_reference_is_the_recorded_event() -> None:
    from datetime import UTC, datetime

    from gatehold.proxy.conversation import Message

    who = conversation()
    raw = message("close_ticket")
    check, ruling = decide(snapshot(), raw, who)
    batch = who.observe(Message(raw, True, datetime.now(UTC), 0, check.rulings))
    (event,) = batch.events
    assert event.id == ruling.ref
    assert (event.policy_decision, event.profile_decision) == (Decision.BLOCK, "deny")


def test_a_learning_profile_still_counts_as_watching() -> None:
    assert not snapshot(ProfileMode.LEARNING).idle
    assert not snapshot(ProfileMode.LEARNING).enforcing
    assert snapshot(ProfileMode.ENFORCE).enforcing
    assert snapshot(None, ToolApprovalMode.ENFORCE).enforcing
    assert snapshot(None).idle


def test_a_rule_knows_its_server_by_name_or_id() -> None:
    rule = Rule(effect=Effect.ALLOW, server="ZEN*", tools=["get_*"])
    assert rule.applies_to(call("get_ticket"), {})
    assert Rule(effect=Effect.ALLOW, server="zendesk-id").applies_to(call("x"), {})
    assert not Rule(effect=Effect.ALLOW, server="jira").applies_to(call("x"), {})
