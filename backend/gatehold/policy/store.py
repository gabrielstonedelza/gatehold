"""Policies in force on the server: from files, which win, and those set through the API."""

import hashlib
import json
import time
from collections.abc import Iterable
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

import structlog
from sqlalchemy import Engine
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.control import (
    CapAction,
    ProfileMode,
    SwitchScope,
    ToolApprovalMode,
    ToolApprovalState,
)
from gatehold.events import ServerStatus
from gatehold.policy.guard import GrantRule, Snapshot, Switch, ToolHashes
from gatehold.policy.model import Conditions, Policy, PolicyError, Scope, parse
from gatehold.store import audit
from gatehold.store.grants import rule_of
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import (
    AgentProfile,
    AuditLog,
    McpServer,
    PolicyTest,
    Tool,
    ToolApproval,
    ToolVersion,
    now,
)
from gatehold.store.models import Policy as PolicyRow
from gatehold.store.writer import Writer

if TYPE_CHECKING:
    from gatehold.policy.profiles import Profiles
    from gatehold.store.caps import UsageCaps
    from gatehold.store.grants import Grants
    from gatehold.store.options import Options
    from gatehold.store.switches import KillSwitches

log = structlog.get_logger(__name__)

MAX_FILE_BYTES = 1_000_000


class FromFileError(Exception):
    """The policy is defined in a file, and can only be changed there."""


TRIAL = timedelta(days=1)
"""How long a policy that looks back has to watch before it may hold calls."""


class NoTrialError(Exception):
    """The policy has not watched real work for long enough."""


class UntestedError(Exception):
    """A policy has to be tested before it blocks anything."""


def _fingerprint(paths: list[Path]) -> tuple[tuple[str, int, int], ...]:
    states = []
    for path in paths:
        stat = path.stat()
        states.append((str(path), stat.st_mtime_ns, stat.st_size))
    return tuple(states)


class Policies:
    def __init__(self, database: Engine, write: Writer, path: Path | None) -> None:
        self._database = database
        self._write = write
        self._path = path
        self._from_files: list[Policy] = []
        self._fingerprint: tuple[tuple[str, int, int], ...] | None = None
        self._version = 0
        self._snapshots: dict[str, Snapshot] = {}
        self._old_wrappers: dict[str, float] = {}
        """When a wrapper that does not know all policies last asked, by server."""
        self.switches: KillSwitches | None = None
        self.caps: UsageCaps | None = None
        self.profiles: Profiles | None = None
        self.grants: Grants | None = None
        self.options: Options | None = None
        self.problem: str | None = None
        """Why the policy files as they are now are not in force."""
        if path is not None:
            self._read_files()  # refuse to start with policies that cannot be read

    # --- Files

    def _files(self) -> list[Path]:
        assert self._path is not None  # noqa: S101 (only called if it is set)
        if self._path.is_dir():
            # Not hidden files, which is how Kubernetes and editors keep their temporary copies.
            found = [p for p in self._path.iterdir() if p.suffix in (".yaml", ".yml")]
            return sorted(p for p in found if not p.name.startswith("."))
        return [self._path]

    def _read_files(self) -> None:
        paths = self._files()
        fingerprint = _fingerprint(paths)
        if fingerprint == self._fingerprint:
            return
        self._fingerprint = fingerprint
        policies: list[Policy] = []
        for path in paths:
            if path.stat().st_size > MAX_FILE_BYTES:
                raise PolicyError(f"{path}: too large")
            try:
                policies += parse(path.read_bytes())
            except PolicyError as error:
                raise PolicyError(f"{path}: {error}") from None
        names = [policy.name for policy in policies]
        if repeated := {name for name in names if names.count(name) > 1}:
            raise PolicyError(f"defined in two files: {', '.join(sorted(repeated))}")
        self._from_files = policies
        self.invalidate()
        log.info("policy_files_loaded", policies=len(policies))
        self._record_files(policies)
        tested = self.tested(policies)
        for policy in policies:
            if policy.enforces and policy.name not in tested:
                log.warning("policy_enforced_untested", policy=policy.name)

    def _record_files(self, policies: list[Policy]) -> None:
        """Who changed them is for the files' own history to say, but that they did belongs in
        the audit log. Not every time that the server starts."""
        content = [policy.model_dump(mode="json", exclude_none=True) for policy in policies]
        text = json.dumps(content, sort_keys=True)
        digest = hashlib.sha256(text.encode()).hexdigest()
        with self._write() as db:
            last = db.exec(
                select(AuditLog)
                .where(AuditLog.target == "policy-files")
                .order_by(col(AuditLog.id).desc())
            ).first()
            if last is None or last.detail.get("digest") != digest:
                audit.record(
                    db,
                    "policy-files",
                    "policy.load_files",
                    "policy-files",
                    digest=digest,
                    policies=content,
                )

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
                log.error("POLICY_FILES_REJECTED", problem=problem, effect="the previous ones stay")
            self.problem = problem

    # --- Policies

    def names_from_files(self) -> set[str]:
        return {policy.name for policy in self._from_files}

    def enforcing(self) -> bool:
        """Whether anything can refuse a call: a policy, tool approval, an agent's profile or a
        usage cap."""
        if any(policy.enforces for policy in self.all()):
            return True
        if self.caps is not None and any(c.action is CapAction.BLOCK for c in self.caps.enabled()):
            return True
        if self.options is not None and self.options.tool_approval is ToolApprovalMode.ENFORCE:
            return True
        with DbSession(self._database) as db:
            found = db.exec(
                select(AgentProfile.agent_id).where(AgentProfile.mode == ProfileMode.ENFORCE)
            ).first()
        return found is not None

    def all(self) -> list[Policy]:
        """In order of name, which decides whose message is shown if several block a call."""
        with DbSession(self._database) as db:
            rows = db.exec(select(PolicyRow)).all()
        stored = [
            Policy(
                name=row.name,
                enabled=row.enabled,
                mode=row.mode,
                scope=Scope.model_validate(row.scope),
                conditions=Conditions.model_validate(row.conditions),
                action=row.action,
                message=row.message,
            )
            for row in rows
            if row.name not in self.names_from_files()
        ]
        return sorted([*stored, *self._from_files], key=lambda policy: policy.name)

    def put(self, policy: Policy, *, untested: bool = False, actor: str) -> None:
        if policy.name in self.names_from_files():
            raise FromFileError
        if policy.enforces and not untested:
            if not self.tested([policy]):
                raise UntestedError
            if self.needs_trial(policy) and not self._watched_long_enough(policy):
                raise NoTrialError
        content = {
            "enabled": policy.enabled,
            "mode": policy.mode,
            "scope": policy.scope.model_dump(mode="json", exclude_none=True),
            "conditions": policy.conditions.model_dump(mode="json", exclude_none=True),
            "action": policy.action,
            "message": policy.message,
        }
        with self._write() as db:
            row = db.exec(select(PolicyRow).where(PolicyRow.name == policy.name)).first()
            if row is None:
                row = PolicyRow(name=policy.name, action=policy.action)
            row.sqlmodel_update(content)
            db.add(row)
            if self.options and policy.conditions.after:
                self.options.note_trial(db, policy.name, policy.digest if policy.enabled else None)
            audit.record(
                db,
                actor,
                "policy.set",
                f"policy:{policy.name}",
                untested=untested,
                policy=policy.model_dump(mode="json", exclude_none=True),
            )
        self.invalidate()

    def delete(self, name: str, *, actor: str) -> None:
        if name in self.names_from_files():
            raise FromFileError
        with self._write() as db:
            row = db.exec(select(PolicyRow).where(PolicyRow.name == name)).first()
            if row is None:
                raise NotFoundError
            db.delete(row)
            if self.options and name in self.options.policy_trials:
                self.options.note_trial(db, name, None)
            audit.record(db, actor, "policy.delete", f"policy:{name}")
        self.invalidate()

    # --- Tests

    def needs_trial(self, policy: Policy) -> bool:
        """Recorded calls do not say how often such a policy would ask: what agents do with their
        own tools is not among them. So it has to watch real work first."""
        if not policy.conditions.after or policy.name in self.names_from_files():
            return False
        current = next((one for one in self.all() if one.name == policy.name), None)
        # What is in force already may be switched off and on again.
        return current is None or not (current.enforces and current.digest == policy.digest)

    def watched_since(self, policy: Policy) -> datetime | None:
        trials = self.options.policy_trials if self.options else {}
        digest, since = trials.get(policy.name, ("", None))
        return since if digest == policy.digest else None

    def _watched_long_enough(self, policy: Policy) -> bool:
        since = self.watched_since(policy)
        return since is not None and now() - since >= TRIAL

    def mark_tested(self, policies: Iterable[Policy], *, actor: str) -> None:
        with self._write() as db:
            for policy in policies:
                db.merge(PolicyTest(digest=policy.digest))
                audit.record(
                    db, actor, "policy.test", f"policy:{policy.name}", digest=policy.digest
                )

    def tested(self, policies: list[Policy]) -> set[str]:
        """The names of those that were tested as they are now."""
        with DbSession(self._database) as db:
            wanted = [policy.digest for policy in policies]
            known = set(
                db.exec(select(PolicyTest.digest).where(col(PolicyTest.digest).in_(wanted)))
            )
        return {policy.name for policy in policies if policy.digest in known}

    # --- Snapshots

    def invalidate(self) -> None:
        """To be called after any change to policies, servers or tools."""
        self._version += 1
        self._snapshots = {}

    @property
    def version(self) -> int:
        """Changes whenever a snapshot may have changed."""
        return self._version

    def heard_from(self, server_id: str, *, old: bool) -> None:
        if old:
            self._old_wrappers[server_id] = time.monotonic()

    def outdated(self) -> list[str]:
        """The names of servers that an old ``gatehold wrap`` runs now. It asks twice a minute."""
        since = time.monotonic() - 60
        ids = [server_id for server_id, at in list(self._old_wrappers.items()) if at > since]
        with DbSession(self._database) as db:
            servers = [db.get(McpServer, server_id) for server_id in ids]
        return sorted({server.name for server in servers if server})

    def snapshot(self, server_id: str) -> Snapshot:
        if known := self._snapshots.get(server_id):
            return known
        version, cache = self._version, self._snapshots
        with DbSession(self._database) as db:
            server = db.get(McpServer, server_id)
            tools = db.exec(select(Tool).where(Tool.server_id == server_id)).all()
            rejected: dict[str, list[str]] = {}
            for tool_id, desc_hash in db.exec(
                select(ToolApproval.tool_id, ToolVersion.desc_hash)
                .where(ToolApproval.tool_version_id == ToolVersion.id)
                .where(ToolApproval.state == ToolApprovalState.REJECTED)
                .where(col(ToolApproval.tool_id).in_([tool.id for tool in tools]))
            ):
                rejected.setdefault(tool_id, []).append(desc_hash)
            snapshot = Snapshot(
                switches=[
                    Switch(
                        id=switch.id,
                        scope=switch.scope,
                        target_id=switch.target_id,
                        reason=switch.reason,
                    )
                    for switch in (self.switches.engaged() if self.switches else [])
                    if switch.scope is not SwitchScope.SERVER or switch.target_id == server_id
                ],
                policies=self.all(),
                server_status=server.status if server else ServerStatus.UNAPPROVED,
                reach=server.reach if server else None,
                code_host=server.code_host if server else None,
                private_repositories=self.options.private_repositories if self.options else {},
                tools={
                    tool.name: ToolHashes(
                        current=tool.desc_hash,
                        approved=tool.approved_hash,
                        rejected=sorted(rejected.get(tool.id, [])),
                    )
                    for tool in tools
                },
                tool_approval=self.options.tool_approval if self.options else ToolApprovalMode.OFF,
                profiles=self.profiles.for_server(db, server_id) if self.profiles else {},
                scopes=self.profiles.scopes if self.profiles else {},
                grants={
                    agent_id: [
                        GrantRule(
                            id=grant.id,
                            rule=rule_of(grant),
                            starts_at=grant.starts_at,
                            expires_at=grant.expires_at,
                        )
                        for grant in found
                    ]
                    for agent_id, found in self.grants.for_server(db, server_id).items()
                }
                if self.grants
                else {},
                caps=self.caps.enabled() if self.caps else [],
                quarantine=self.options.quarantine_for(server_id) if self.options else None,
                exceeded=self.caps.exceeded() if self.caps else [],
            )
        if version == self._version:  # otherwise something changed while this was read
            cache[server_id] = snapshot
        return snapshot
