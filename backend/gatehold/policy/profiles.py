"""The agents' profiles: in the database, and optionally from files that win (addendum 01, A1)."""

import hashlib
import json
from collections.abc import Callable
from fnmatch import fnmatchcase
from pathlib import Path

import structlog
from sqlalchemy import Engine
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.control import Effect
from gatehold.policy.profile import Profile, ProfileError, Rule, parse_profile
from gatehold.store import audit
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import (
    Agent,
    AgentProfile,
    AgentRegister,
    AuditLog,
    McpServer,
    PolicyTest,
    ProfileRule,
    ToolUse,
    now,
)
from gatehold.store.writer import Writer

log = structlog.get_logger(__name__)

FROM_FILE = "file"
"""``created_by`` of profiles that a file defines."""
MAX_FILE_BYTES = 1_000_000


class FromFileError(Exception):
    """The profile is defined in a file, and can only be changed there."""


def _rule(row: ProfileRule) -> Rule:
    given = {
        "id": row.id,
        "effect": row.effect,
        "server": row.server,
        "tools": row.tools or ["*"],
        "args": row.arg_constraints or None,
        "data_scopes": row.data_scopes or None,
        "destinations": row.destinations.get("domains") or None,
        "approval_timeout_s": row.approval_timeout_s,
    }
    # Fields that are not given are left out: an empty one would be refused.
    return Rule.model_validate({name: value for name, value in given.items() if value is not None})


def _row(profile_id: str, position: int, rule: Rule) -> ProfileRule:
    return ProfileRule(
        profile_id=profile_id,
        position=position,
        effect=rule.effect,
        server=rule.server,
        tools=rule.tools,
        arg_constraints={
            name: test.model_dump(mode="json", exclude_none=True)
            for name, test in (rule.args or {}).items()
        },
        data_scopes=rule.data_scopes or [],
        destinations={"domains": rule.destinations} if rule.destinations else {},
        approval_timeout_s=rule.approval_timeout_s,
    )


def _for(server: McpServer | None, server_id: str, rule: Rule) -> bool:
    names = {server_id.lower(), *([server.name.lower()] if server else [])}
    return any(fnmatchcase(name, rule.server.lower()) for name in names)


class Profiles:
    def __init__(
        self,
        database: Engine,
        write: Writer,
        scopes: dict[str, list[str]],
        path: Path | None = None,
        changed: Callable[[], None] = lambda: None,
    ) -> None:
        """``changed`` is called after a profile changed."""
        self._database = database
        self._write = write
        self.scopes = scopes
        self._path = path
        self._changed = changed
        self._from_files: dict[str, Profile] = {}
        """By the agent's name or id, as the file gives it."""
        self._fingerprint: tuple[tuple[str, int, int], ...] | None = None
        self.problem: str | None = None
        if path is not None:
            self._read_files()  # refuse to start with profiles that cannot be read

    # --- Reading

    @staticmethod
    def _profile(db: DbSession, row: AgentProfile) -> Profile:
        rules = db.exec(
            select(ProfileRule)
            .where(ProfileRule.profile_id == row.id)
            .order_by(col(ProfileRule.position))
        )
        return Profile(mode=row.mode, rules=[_rule(rule) for rule in rules])

    def get(self, agent_id: str) -> tuple[AgentProfile, Profile]:
        with DbSession(self._database) as db:
            row = db.exec(select(AgentProfile).where(AgentProfile.agent_id == agent_id)).first()
            if row is None:
                raise NotFoundError
            return row, self._profile(db, row)

    def for_server(self, db: DbSession, server_id: str) -> dict[str, Profile]:
        """Every agent's profile, with only the rules that can apply to this server."""
        server = db.get(McpServer, server_id)
        rules: dict[str, list[Rule]] = {}
        for row in db.exec(select(ProfileRule).order_by(col(ProfileRule.position))):
            rule = _rule(row)
            if _for(server, server_id, rule):
                rules.setdefault(row.profile_id, []).append(rule)
        return {
            row.agent_id: Profile(mode=row.mode, rules=rules.get(row.id, []))
            for row in db.exec(select(AgentProfile))
        }

    def suggest(self, agent_id: str) -> list[Rule]:
        """Allow rules for what the agent did so far, one per server."""
        with DbSession(self._database) as db:
            uses = db.exec(
                select(ToolUse, McpServer)
                .where(ToolUse.agent_id == agent_id, ToolUse.server_id == McpServer.id)
                .order_by(McpServer.name, ToolUse.tool_name)
            ).all()
        tools: dict[str, list[str]] = {}
        for use, server in uses:
            tools.setdefault(server.name, []).append(use.tool_name)
        return [
            Rule(effect=Effect.ALLOW, server=server, tools=names) for server, names in tools.items()
        ]

    # --- Replays

    @staticmethod
    def _marker(profile: Profile) -> str:
        return f"profile:{profile.digest}"

    def replayed(self, profile: Profile) -> bool:
        """Whether these rules were tried on recorded calls."""
        with DbSession(self._database) as db:
            return db.get(PolicyTest, self._marker(profile)) is not None

    def mark_replayed(self, agent_id: str, profile: Profile, *, actor: str, **result: int) -> None:
        with self._write() as db:
            db.merge(PolicyTest(digest=self._marker(profile)))
            audit.record(db, actor, "profile.replay", f"agent:{agent_id}", **result)

    # --- Changing

    def check(self, profile: Profile) -> None:
        if unknown := profile.unknown_scopes(self.scopes):
            known = ", ".join(sorted(self.scopes)) or "none"
            raise ProfileError(f"no such data scope: {', '.join(unknown)}. Known: {known}")

    def put(
        self,
        agent_id: str,
        profile: Profile,
        *,
        actor: str,
        from_file: bool = False,
        template: str | None = None,
    ) -> None:
        """``template`` is the template the rules came from. Otherwise the one before is kept."""
        self.check(profile)
        with self._write() as db:
            row = db.exec(select(AgentProfile).where(AgentProfile.agent_id == agent_id)).first()
            if row is None:
                if db.get(Agent, agent_id) is None:
                    raise NotFoundError
                row = AgentProfile(agent_id=agent_id)
            if row.created_by == FROM_FILE and not from_file:
                raise FromFileError
            before = row.mode
            self._replace(db, row, profile)
            if from_file:
                row.created_by = FROM_FILE
            elif row.created_by is None:
                row.created_by = actor
            if template is not None:
                row.template_id = template
            db.add(row)
            audit.record(
                db,
                actor,
                "profile.set",
                f"agent:{agent_id}",
                mode=profile.mode.value,
                before=before.value,
                template=template,
                version=row.version,
                rules=[
                    rule.model_dump(mode="json", exclude_none=True, exclude={"id"})
                    for rule in profile.rules
                ],
            )
        self._changed()

    @staticmethod
    def _replace(db: DbSession, row: AgentProfile, profile: Profile) -> None:
        for old in db.exec(select(ProfileRule).where(ProfileRule.profile_id == row.id)):
            db.delete(old)
        row.mode = profile.mode
        row.version = (row.version or 0) + 1
        row.updated_at = now()
        db.add(row)
        db.flush()
        for position, rule in enumerate(profile.rules):
            db.add(_row(row.id, position, rule))

    def ensure(self, db: DbSession, agent: Agent) -> None:
        """For an agent that has just appeared: a profile, in learning mode unless a file says
        otherwise, and an empty entry in the register."""
        if db.exec(select(AgentProfile).where(AgentProfile.agent_id == agent.id)).first() is None:
            row = AgentProfile(agent_id=agent.id)
            given = self._from_files.get(agent.id) or self._from_files.get(agent.name)
            if given is not None:
                row.created_by = FROM_FILE
                self._replace(db, row, given)
            db.add(row)
        if db.get(AgentRegister, agent.id) is None:
            db.add(AgentRegister(agent_id=agent.id))

    # --- Files

    def _files(self) -> list[Path]:
        assert self._path is not None  # noqa: S101 (only called if it is set)
        if self._path.is_dir():
            found = [p for p in self._path.iterdir() if p.suffix in (".yaml", ".yml")]
            return sorted(p for p in found if not p.name.startswith("."))
        return [self._path]

    def _read_files(self) -> None:
        paths = self._files()
        fingerprint = tuple(
            (str(path), path.stat().st_mtime_ns, path.stat().st_size) for path in paths
        )
        if fingerprint == self._fingerprint:
            return
        profiles: dict[str, Profile] = {}
        for path in paths:
            if path.stat().st_size > MAX_FILE_BYTES:
                raise ProfileError(f"{path}: too large")
            try:
                profile = parse_profile(path.read_bytes())
                self.check(profile)
            except ProfileError as error:
                raise ProfileError(f"{path}: {error}") from None
            agent = profile.agent or path.stem
            if agent in profiles:
                raise ProfileError(f"{path}: another file is for the agent {agent}")
            profiles[agent] = profile
        self._fingerprint = fingerprint
        self._from_files = profiles
        self._apply_files()
        log.info("profile_files_loaded", profiles=len(profiles))

    def _apply_files(self) -> None:
        content = {
            agent: profile.model_dump(mode="json", exclude_none=True)
            for agent, profile in sorted(self._from_files.items())
        }
        digest = hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()
        with self._write() as db:
            for agent in db.exec(select(Agent)):
                row = db.exec(
                    select(AgentProfile).where(AgentProfile.agent_id == agent.id)
                ).first() or AgentProfile(agent_id=agent.id)
                given = self._from_files.get(agent.id) or self._from_files.get(agent.name)
                if given is not None:
                    self._replace(db, row, given)
                    row.created_by = FROM_FILE
                elif row.created_by == FROM_FILE:
                    row.created_by = None  # its file is gone: what it said stays, now editable
                db.add(row)
            last = db.exec(
                select(AuditLog)
                .where(AuditLog.target == "profile-files")
                .order_by(col(AuditLog.id).desc())
            ).first()
            if last is None or last.detail.get("digest") != digest:
                audit.record(
                    db, "profile-files", "profile.load_files", "profile-files", digest=digest
                )
        self._changed()

    def reload(self) -> None:
        """Take over changes to the files. If they cannot be read, what was in force stays so."""
        if self._path is None:
            return
        try:
            before = self._fingerprint
            self._read_files()
            if self._fingerprint != before:
                self.problem = None
        except (OSError, ValueError) as error:
            problem = str(error)
            if problem != self.problem:
                log.error(
                    "PROFILE_FILES_REJECTED", problem=problem, effect="the previous ones stay"
                )
            self.problem = problem
