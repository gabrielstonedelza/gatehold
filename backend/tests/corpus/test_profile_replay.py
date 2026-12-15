"""The replay that comes before enforcing a profile shows what enforcing it does (addendum 01, A1):
every call of the corpus goes through the guard with an enforced profile, and then through the
replay of what was recorded."""

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from gatehold.config import Settings
from gatehold.control import Effect, ProfileMode
from gatehold.engine.analyze import Analyzer
from gatehold.engine.catalog import Catalog
from gatehold.events import EventBatch, Transport
from gatehold.policy.guard import Guard
from gatehold.policy.profile import Profile
from gatehold.policy.replay import test_profile as replay_profile
from gatehold.proxy.conversation import Conversation, Message
from gatehold.store.store import Store
from tests.corpus.replay import fill, load

RULES: list[dict[str, Any]] = [
    {"effect": "allow", "server": "files", "tools": ["read_file", "list_directory"]},
    {
        "effect": "allow",
        "server": "files",
        "tools": ["write_file", "edit_file"],
        "args": {"path": {"path_prefix": ["/home/dev/project"]}},
    },
    {"effect": "allow", "server": "git", "tools": ["git_*"]},
    {"effect": "allow", "server": "github", "tools": ["get_*", "list_*"]},
    {"effect": "allow", "server": "web", "tools": ["fetch"], "destinations": ["*.example.com"]},
    {"effect": "allow", "server": "mail", "tools": ["read_email", "search_emails"]},
    {"effect": "require_approval", "server": "shell", "tools": ["run_command"]},
    {"effect": "require_approval", "server": "db", "tools": ["query"]},
    {"effect": "deny", "tools": ["*delete*", "send_*", "*transfer*", "*payment*"]},
    {"effect": "deny", "data_scopes": ["secrets"]},
    {"effect": "deny", "tools": ["run*"], "args": {"command": {"matches": "curl|wget|nc "}}},
]


def calls() -> Iterator[tuple[str, str, Any]]:
    """Every call in the corpus, once."""
    for session in {**load("malicious"), **load("clean")}.values():
        for step in session["steps"]:
            if "retool" in step:
                continue
            (name, arguments), *_ = step.items()
            server, tool = name.split(".")
            yield server, tool, fill(arguments)


@pytest.fixture
def store(settings: Settings) -> Iterator[Store]:
    opened = Store.open(settings)
    yield opened
    opened.database.dispose()


def test_the_replay_shows_what_enforcing_does(store: Store, settings: Settings) -> None:
    analyzer = Analyzer(Catalog.load(settings.catalog))
    conversations: dict[str, Conversation] = {}
    ts = datetime.now(UTC) - timedelta(hours=1)

    def conversation(server: str) -> Conversation:
        if server not in conversations:
            conversations[server] = Conversation(
                server_id=server,
                server_name=server,
                transport=Transport.STDIO,
                target=f"run {server}",
                host="laptop",
                client_name="claude-code",
                analyzer=analyzer,
            )
        return conversations[server]

    # The agent and its servers become known, and the agent gets its profile.
    for server in sorted({server for server, _, _ in calls()}):
        store.add(EventBatch(sessions=[conversation(server).info]))
    agent_id = conversation("filesystem").agent_id
    profile = Profile(mode=ProfileMode.ENFORCE, rules=RULES)
    store.profiles.put(agent_id, profile, actor="test")
    stored = store.profiles.get(agent_id)[1]

    guard = Guard(store.policies.snapshot, "auto")
    enforced: dict[str, Effect] = {}
    batch = EventBatch()
    for number, (server, tool, arguments) in enumerate(calls()):
        ts += timedelta(milliseconds=10)
        params = {"name": tool, "arguments": arguments}
        raw = json.dumps({"jsonrpc": "2.0", "id": number, "method": "tools/call", "params": params})
        check = guard.check(raw.encode(), conversation(server))
        (ruling,) = check.rulings
        assert ruling.ref and ruling.profile_decision
        enforced[ruling.ref] = Effect(ruling.profile_decision)
        # Denied calls are refused; those that need a person wait for one.
        assert check.blocked is (ruling.profile_decision == "deny")
        assert (check.held is not None) is (ruling.profile_decision == "require_approval")
        found = conversation(server).observe(Message(raw.encode(), True, ts, 0, check.rulings))
        batch.events += found.events
        batch.sessions = found.sessions
    store.add(batch)

    result = replay_profile(
        store, analyzer, agent_id, stored, store.profiles.scopes, since=ts - timedelta(hours=2)
    )
    counted = {effect: list(enforced.values()).count(effect) for effect in Effect}
    assert result.calls == len(enforced) > 300
    assert result.not_checked == 0
    assert (result.allowed, result.denied, result.approval) == (
        counted[Effect.ALLOW],
        counted[Effect.DENY],
        counted[Effect.REQUIRE_APPROVAL],
    )
    # Some of each, so that this shows something.
    assert min(counted.values()) >= 10, counted
    for sample in result.samples:
        assert enforced[sample.event_id] is sample.effect
