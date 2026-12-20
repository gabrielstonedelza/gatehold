"""Upgrading from the last release: a database and event files that version 0.1.0 wrote, with
activity, accounts, approvals, a policy, detections and a case."""

import json
import shutil
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text
from sqlmodel import Session as DbSession
from sqlmodel import col, func, select

from gatehold.config import Settings
from gatehold.control import ProfileMode, QuarantineSetting, ToolApprovalMode, ToolApprovalState
from gatehold.events import Transport
from gatehold.policy.guard import Guard
from gatehold.proxy.conversation import Conversation
from gatehold.store import audit
from gatehold.store.database import open_database
from gatehold.store.models import (
    Agent,
    AgentProfile,
    AgentRegister,
    ApprovalRequest,
    Detection,
    Policy,
    ProfileRule,
    QuarantineEvent,
    Tool,
    ToolApproval,
    ToolVersion,
    User,
)
from gatehold.store.store import Store

RELEASE = Path(__file__).parent / "release-0.1.0"


@pytest.fixture
def upgraded(settings: Settings) -> Store:
    settings.data_dir.mkdir(mode=0o700)
    shutil.copy(RELEASE / "gatehold.db", settings.sqlite_path)
    shutil.copytree(RELEASE / "events", settings.data_dir / "events")
    return Store.open(settings)


def test_nothing_is_lost(upgraded: Store) -> None:
    with DbSession(upgraded.database) as db:
        counts = {
            model.__name__: db.exec(select(func.count()).select_from(model)).one()
            for model in (Agent, Tool, ToolVersion, Detection, User, Policy)
        }
        assert counts == {
            "Agent": 3,
            "Tool": 7,
            "ToolVersion": 8,
            "Detection": 9,
            "User": 3,
            "Policy": 1,
        }
        # The migration writes no audit entries, so the chain is still whole.
        assert audit.verify(db).broken_at is None
    assert upgraded.events.recent()


def test_no_agent_is_restricted(upgraded: Store) -> None:
    with DbSession(upgraded.database) as db:
        agents = set(db.exec(select(Agent.id)))
        profiles = db.exec(select(AgentProfile)).all()
        assert {profile.agent_id for profile in profiles} == agents
        assert {profile.mode for profile in profiles} == {ProfileMode.LEARNING}
        assert db.exec(select(ProfileRule)).first() is None
        registered = db.exec(select(AgentRegister)).all()
        assert {entry.agent_id for entry in registered} == agents
        assert all(entry.owner_user_id is None for entry in registered)


def test_tool_approvals_carry_over(upgraded: Store) -> None:
    with DbSession(upgraded.database) as db:
        tools = {tool.id: tool for tool in db.exec(select(Tool))}
        approvals = db.exec(select(ToolApproval)).all()
        # One for the current version of each tool, and none for earlier versions.
        assert sorted(a.tool_id for a in approvals) == sorted(tools)
        for approval in approvals:
            tool = tools[approval.tool_id]
            version = db.get(ToolVersion, approval.tool_version_id)
            assert version is not None and version.desc_hash == tool.desc_hash
            approved = tool.approved_hash == tool.desc_hash
            assert approval.state is (
                ToolApprovalState.APPROVED if approved else ToolApprovalState.PENDING
            )
        states = [a.state for a in approvals]
        assert states.count(ToolApprovalState.APPROVED) == 4
        # What existing policies compare with is unchanged.
        assert db.exec(select(func.count()).where(col(Tool.approved_hash).is_not(None))).one() == 4


def test_reopening_after_the_upgrade_changes_nothing(settings: Settings, upgraded: Store) -> None:
    with DbSession(upgraded.database) as db:
        before = db.exec(select(func.count()).select_from(ToolApproval)).one()
    upgraded.close()
    with DbSession(Store.open(settings).database) as db:
        assert db.exec(select(func.count()).select_from(ToolApproval)).one() == before


def test_people_keep_their_accounts(upgraded: Store) -> None:
    """They log in as before, then add a second factor: a password alone opens nothing else."""
    users = upgraded.accounts.everyone()
    assert len(users) == 3
    for user in users:
        assert user.active and user.failures == 0 and user.locked_until is None
        assert not upgraded.accounts.has_second_factor(user)
    # The administrator set a password; the others were invited and have not yet.
    assert [bool(user.password_hash) for user in users] == [True, False, False]
    assert upgraded.accounts.exist()


def test_nothing_is_blocked_after_the_upgrade(upgraded: Store) -> None:
    """Profiles learn, tool approval only watches: every call the old release saw still passes."""
    assert upgraded.options.tool_approval is ToolApprovalMode.MONITOR
    # Results reach agents as before.
    assert upgraded.options.quarantine is QuarantineSetting.OFF
    with DbSession(upgraded.database) as db:
        names = {agent.id: agent.name for agent in db.exec(select(Agent))}
    guard = Guard(upgraded.policies.snapshot, "auto")
    calls = [event for event in upgraded.events.recent(500) if event.method == "tools/call"]
    assert {event.agent_id for event in calls} == set(names)
    for event in calls:
        conversation = Conversation(
            server_id=event.server_id,
            server_name=event.server_id,
            transport=Transport.STDIO,
            target="run",
            host="laptop",
            client_name=names[event.agent_id],
            enrolled_as=(event.agent_id, names[event.agent_id]),
        )
        params: dict[str, object] = {"name": event.tool_name, "arguments": {}}
        raw = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
        check = guard.check(raw.encode(), conversation)
        assert not check.blocked, event
        (ruling,) = check.rulings
        # The profile was asked, and only learned.
        assert ruling.profile_decision == "deny"


def test_code_guard_keeps_approvals_and_detections(tmp_path: Path) -> None:
    """Migration 0012 rebuilds two tables, in a database as version 0.3.0 leaves it."""
    path = tmp_path / "gatehold.db"
    config = Config()
    config.set_main_option("script_location", "gatehold.store:migrations")
    with create_engine(f"sqlite:///{path}").connect() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "0011")
        at = "2026-12-01 10:00:00.000000"
        for table, row in (
            ("agent", {"id": "a", "name": "x", "client_type": "cursor", "host": "h",
                       "first_seen": at, "last_seen": at}),
            ("mcpserver", {"id": "m", "name": "m", "transport": "stdio", "command_or_url": "run",
                           "status": "approved", "first_seen": at, "last_seen": at}),
            ("approvalrequest", {"id": "r", "ts": at, "agent_id": "a", "session_id": "s",
                                 "server_id": "m", "tool_name": "t", "args_redacted": "{}",
                                 "args_digest": "d", "reason": "why", "risk_summary": "",
                                 "state": "approved", "for_session": 0, "timeout_s": 60}),
            ("detection", {"id": "d", "ts": at, "updated_at": at, "occurrences": 3,
                           "class_code": "GH-05", "rule": "GH-05.x", "fingerprint": "f",
                           "severity": "high", "confidence": "high", "title": "T",
                           "explanation": "E", "excerpt": "", "agent_id": "a", "server_id": "m",
                           "evidence_event_ids": "[]", "atlas_ids": "[]", "owasp_ids": "[]",
                           "status": "open"}),
            ("quarantineevent", {"id": "q", "ts": at, "event_id": "e", "detection_id": "d",
                                 "server_id": "m", "action": "strip", "original_hash": "h"}),
        ):  # fmt: skip
            names, values = ", ".join(row), ", ".join(f":{name}" for name in row)
            connection.execute(text(f"INSERT INTO {table} ({names}) VALUES ({values})"), row)  # noqa: S608
        connection.commit()
    database = open_database(path)
    with DbSession(database) as db:
        request = db.get(ApprovalRequest, "r")
        assert request is not None and request.server_id == "m" and request.code_change_id is None
        detection = db.get(Detection, "d")
        assert detection is not None and (detection.occurrences, detection.title) == (3, "T")
        assert detection.code_finding_id is None
        event = db.get(QuarantineEvent, "q")
        assert event is not None and event.detection_id == "d"
        assert db.connection().execute(text("PRAGMA foreign_key_check")).all() == []
    database.dispose()
