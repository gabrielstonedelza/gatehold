"""Code Guard's records (addendum 02, sections 7 and 8): who changed which code, for which task."""

import hashlib
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import Engine, String, cast, update
from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.codeguard import evidence, zones
from gatehold.codeguard.names import CodeMode
from gatehold.codeguard.report import ChangeReport, PromptReport, RepoInfo, SessionId
from gatehold.proxy.conversation import make_id
from gatehold.proxy.redact import Redactor
from gatehold.store import audit
from gatehold.store.inventory import Inventory, NotFoundError
from gatehold.store.models import (
    CodeChange,
    CodeFinding,
    CodeGuardConfig,
    CodeSession,
    Repo,
    TaskPrompt,
    now,
)
from gatehold.store.tokens import Enrolled
from gatehold.store.writer import Writer

MAX_PROMPT = 16_000
MAX_KEYWORDS = 60
_LETTERS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
"""Without those that look alike: people type references."""
_WORD = re.compile(r"[a-z][a-z0-9_.-]{1,40}[a-z0-9]")
_STOP = set(
    re.findall(
        r"\w+",
        "the and for with from that this then than have has had not but are was were will would"
        " can could should into onto over under about also just please make sure when where which"
        " what who why how all any some each its your our their there here you they them",
    )
)


@dataclass(frozen=True)
class Who:
    """The agent behind a report. Its token wins over what it says."""

    agent_id: str
    name: str
    host: str
    enrolled: bool | None

    @classmethod
    def of(cls, session: SessionId, host: str, token: Enrolled | None, tag: bool) -> "Who":
        if token is not None:
            return cls(token.agent_id, token.agent_name, host, True)
        name = session.agent_name
        return cls(make_id(name, host), name, host, False if tag else None)


def remote(url: str | None) -> str | None:
    """Without a user name, password or token, which are often part of it."""
    if not url:
        return None
    if "://" not in url:  # git@host:owner/name, or a directory
        _, at, rest = url.rpartition("@")
        return Redactor().text(rest) if at and ":" in rest else None
    try:
        parts = urlsplit(url)
        if not parts.hostname:
            return None
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return None
    return Redactor().text(f"{parts.scheme}://{parts.hostname}{port}{parts.path}")


def _plain(path: str) -> str:
    """Forward slashes, and without steps that lead nowhere."""
    path = path.replace("\\", "/")
    parts: list[str] = []
    for part in path.split("/"):
        if part == ".." and parts and parts[-1] != "..":
            parts.pop()
        elif part not in ("", "."):
            parts.append(part)
    return ("/" if path.startswith("/") else "") + "/".join(parts)


def located(path: str, repo: RepoInfo) -> str:
    """As it is kept: relative to the repository, or to the person's home directory."""
    root, plain = _plain(repo.root), _plain(path)
    absolute = path.startswith("/") or re.match(r"[A-Za-z]:[\\/]", path) is not None
    if not absolute:
        plain = _plain(f"{root}/{path}")
    if plain.startswith(f"{root}/"):
        return plain[len(root) + 1 :]
    home = _plain(repo.home) if repo.home else None
    if home and plain.startswith(f"{home}/"):
        return "~" + plain[len(home) :]
    return plain


def keywords(prompt: str) -> list[str]:
    """The words that say what the task is about, in their order."""
    words = dict.fromkeys(_WORD.findall(prompt.lower()))
    return [word for word in words if word not in _STOP][:MAX_KEYWORDS]


class Code:
    def __init__(
        self,
        database: Engine,
        write: Writer,
        inventory: Inventory,
        changed: Callable[[], None] = lambda: None,
    ) -> None:
        """``changed`` is called when there is a new agent."""
        self._database = database
        self._write = write
        self._inventory = inventory
        self._changed = changed

    # --- From capture points

    def record(self, report: ChangeReport, who: Who | None) -> list[CodeChange]:
        """Raises ``DiffError`` if the diff cannot be read."""
        rows = []
        # Before the database is locked: this takes the time.
        for file, before, after in report.changes():
            kept = evidence.collect(file, before, after)
            path = located(file.path, report.repo)
            old_path = located(file.old_path, report.repo) if file.old_path else None
            added, removed = file.added, file.removed
            touched = zones.classify(
                path,
                [line.text for line in (*added, *removed)],
                old_path=old_path,
                credentials=bool(kept.credentials),
            )
            rows.append(
                CodeChange(
                    reference="CG-" + "".join(secrets.choice(_LETTERS) for _ in range(8)),
                    repo_id="",
                    capture_point=report.capture_point,
                    branch=report.repo.branch,
                    commit_sha=report.commit_sha,
                    file_path=path,
                    old_path=old_path,
                    kind=file.kind,
                    lines_added=len(added),
                    lines_removed=len(removed),
                    hunk_hash=kept.hunk_hash,
                    diff_redacted=kept.diff,
                    zones=[zone.value for zone in touched],
                )
            )
        with self._write() as db:
            self._inventory.new_agents = 0
            repo = self._repo(db, report.repo)
            session = self._session(db, report.session, who)
            task = (
                db.exec(
                    select(TaskPrompt)
                    .where(TaskPrompt.session_id == session.id)
                    .order_by(col(TaskPrompt.ts).desc())
                ).first()
                if session
                else None
            )
            for row in rows:
                row.repo_id = repo.id
                row.agent_id = session.agent_id if session else None
                row.session_id = session.id if session else None
                row.task_prompt_id = task.id if task else None
                db.add(row)
            db.flush()
            for row in rows:
                db.refresh(row)
                db.expunge(row)
            new_agent = bool(self._inventory.new_agents)
        if new_agent:
            self._changed()
        return rows

    def add_prompt(self, report: PromptReport, who: Who) -> TaskPrompt:
        text = Redactor().text(report.prompt)
        if len(text) > MAX_PROMPT:
            text = text[:MAX_PROMPT] + evidence.CUT
        with self._write() as db:
            self._inventory.new_agents = 0
            session = self._session(db, report.session, who)
            assert session is not None  # noqa: S101 (narrows the type)
            prompt = TaskPrompt(
                session_id=session.id, prompt_redacted=text, keywords=keywords(text)
            )
            db.add(prompt)
            db.flush()
            db.refresh(prompt)
            db.expunge(prompt)
            new_agent = bool(self._inventory.new_agents)
        if new_agent:
            self._changed()
        return prompt

    @staticmethod
    def _repo(db: DbSession, info: RepoInfo) -> Repo:
        root = _plain(info.root)
        digest = hashlib.sha256(f"{info.host}\0{root}".encode("utf-8", "replace")).hexdigest()
        repo = db.exec(select(Repo).where(Repo.root_path_hash == digest)).first()
        if repo is None:
            repo = Repo(
                name=info.name or PurePosixPath(root).name or "/",
                host=info.host,
                root_path_hash=digest,
            )
        repo.remote_url = remote(info.remote_url) or repo.remote_url
        repo.last_seen = now()
        db.add(repo)
        db.flush()
        return repo

    def _session(
        self, db: DbSession, given: SessionId | None, who: Who | None
    ) -> CodeSession | None:
        if given is None or who is None:
            return None
        moment = now()
        self._inventory.see_agent(
            db, who.agent_id, who.name, who.host, moment, moment, enrolled=who.enrolled
        )
        db.flush()
        session = db.exec(
            select(CodeSession)
            .where(CodeSession.agent_id == who.agent_id)
            .where(CodeSession.client_session == given.client_session)
        ).first() or CodeSession(agent_id=who.agent_id, client_session=given.client_session)
        session.last_seen = moment
        db.add(session)
        db.flush()
        return session

    # --- For people

    def repos(self) -> list[Repo]:
        with DbSession(self._database) as db:
            return list(db.exec(select(Repo).order_by(col(Repo.last_seen).desc())))

    def repo(self, repo_id: str) -> Repo:
        with DbSession(self._database) as db:
            repo = db.get(Repo, repo_id)
            if repo is None:
                raise NotFoundError("repo")
            return repo

    def set_mode(self, repo_id: str, mode: CodeMode, *, actor: str) -> Repo:
        with self._write() as db:
            repo = db.get(Repo, repo_id)
            if repo is None:
                raise NotFoundError("repo")
            if repo.mode is not mode:
                audit.record(
                    db,
                    actor,
                    "code.set_mode",
                    f"repo:{repo.id}",
                    name=repo.name,
                    before=repo.mode.value,
                    after=mode.value,
                )
                repo.mode = mode
                db.add(repo)
            db.flush()
            db.refresh(repo)
            db.expunge(repo)
        return repo

    def config(self, repo_id: str) -> CodeGuardConfig:
        with DbSession(self._database) as db:
            if db.get(Repo, repo_id) is None:
                raise NotFoundError("repo")
            return db.get(CodeGuardConfig, repo_id) or CodeGuardConfig(repo_id=repo_id)

    def set_config(
        self,
        repo_id: str,
        *,
        allow_domains: list[str],
        allow_packages: list[str],
        suppressions: list[dict[str, Any]],
        actor: str,
    ) -> CodeGuardConfig:
        with self._write() as db:
            repo = db.get(Repo, repo_id)
            if repo is None:
                raise NotFoundError("repo")
            config = db.get(CodeGuardConfig, repo_id) or CodeGuardConfig(repo_id=repo_id)
            config.allow_domains = allow_domains
            config.allow_packages = allow_packages
            config.suppressions = suppressions
            config.updated_at, config.updated_by = now(), actor
            db.add(config)
            audit.record(
                db,
                actor,
                "code.set_config",
                f"repo:{repo.id}",
                name=repo.name,
                allow_domains=allow_domains,
                allow_packages=allow_packages,
                suppressions=suppressions,
            )
            db.flush()
            db.refresh(config)
            db.expunge(config)
        return config

    def changes(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        zone: str | None = None,
        since: datetime | None = None,
        until: datetime | None = None,
        **equal: Any,
    ) -> list[CodeChange]:
        """Newest first. ``equal`` are columns and the values they must have."""
        query = select(CodeChange).order_by(col(CodeChange.ts).desc(), CodeChange.id)
        for name, wanted in equal.items():
            if wanted is not None:
                query = query.where(getattr(CodeChange, name) == wanted)
        if since:
            query = query.where(CodeChange.ts >= since)
        if until:
            query = query.where(CodeChange.ts < until)
        if zone:
            # Zones are stored as a list in JSON, and no zone's name contains another in quotes.
            query = query.where(cast(CodeChange.zones, String).contains(f'"{zone}"'))
        with DbSession(self._database) as db:
            return list(db.exec(query.limit(limit).offset(offset)))

    def change(self, key: str) -> tuple[CodeChange, list[CodeFinding], TaskPrompt | None]:
        """By id or by reference."""
        by = CodeChange.reference if key.startswith("CG-") else CodeChange.id
        with DbSession(self._database) as db:
            change = db.exec(select(CodeChange).where(by == key)).first()
            if change is None:
                raise NotFoundError("change")
            findings = list(
                db.exec(
                    select(CodeFinding)
                    .where(CodeFinding.change_id == change.id)
                    .order_by(col(CodeFinding.line_start))
                )
            )
            task = db.get(TaskPrompt, change.task_prompt_id) if change.task_prompt_id else None
            return change, findings, task

    def forget(self, retention_days: int) -> None:
        """Removes code and prompts. That there was a change, and by whom, stays on record."""
        oldest = now() - timedelta(days=retention_days)
        with self._write() as db:
            db.exec(
                update(CodeChange)
                .where(col(CodeChange.ts) < oldest, col(CodeChange.diff_redacted) != "")
                .values(diff_redacted="")
            )
            db.exec(
                update(TaskPrompt)
                .where(col(TaskPrompt.ts) < oldest, col(TaskPrompt.prompt_redacted) != "")
                .values(prompt_redacted="", keywords=[])
            )
