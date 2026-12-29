"""What the AI reviewer is asked, and what becomes of its answers (addendum 02, section 6)."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Engine
from sqlmodel import Session as DbSession
from sqlmodel import col, func, select

from gatehold.analyst.review import MAX_DIFFS, Claim, Shown, Verdict
from gatehold.codeguard import zones
from gatehold.codeguard.names import CapturePoint, FindingSource
from gatehold.codeguard.opinions import NOT_ASKED, SUSPICIOUS
from gatehold.engine.engine import Engine as Detector
from gatehold.events import Confidence, Severity
from gatehold.store.models import (
    Agent,
    CodeChange,
    CodeFinding,
    CodeGuardConfig,
    CodeReview,
    Repo,
    TaskPrompt,
    now,
)
from gatehold.store.options import Options
from gatehold.store.writer import Writer

QUIET = timedelta(seconds=20)
"""Without a further change, the agent is probably done with this part."""
LONGEST = timedelta(minutes=3)
"""That a change waits while the agent goes on."""
OLDEST = timedelta(hours=1)
"""Older changes are not sent anymore, as after the server was off."""
MOST_A_DAY = 300
MOST_FILES = 40
MOST_PROMPTS = 10

_HIGHER = {"info": "low", "low": "medium", "medium": "high"}
_SURER = {"low": "medium", "medium": "high", "high": "high"}


@dataclass(frozen=True)
class Batch:
    """Changes of one session that are reviewed together."""

    session_id: str
    changes: list[Shown]
    """Oldest first."""
    task: list[str]
    findings: list[dict[str, Any]]


class Reviews:
    def __init__(self, database: Engine, write: Writer, engine: Detector, options: Options) -> None:
        self._database = database
        self._write = write
        self._engine = engine
        self._options = options

    def today(self) -> int:
        """How many requests were sent in the last 24 hours."""
        with DbSession(self._database) as db:
            return db.exec(
                select(func.count())
                .select_from(CodeReview)
                .where(CodeReview.ts >= now() - timedelta(days=1), CodeReview.characters > 0)
            ).one()

    def waiting(self) -> list[Batch]:
        """What is to be reviewed now. Only what was changed since the reviewer was switched on."""
        switched_on = self._options.reviews_since
        if switched_on is None:
            return []
        moment = now()
        since = max(switched_on, moment - OLDEST)
        with DbSession(self._database) as db:
            rows = db.exec(
                select(CodeChange)
                .where(CodeChange.ts >= since, col(CodeChange.review_id).is_(None))
                .where(col(CodeChange.session_id).is_not(None), CodeChange.diff_redacted != "")
                .where(CodeChange.kind != "command")
                .order_by(col(CodeChange.ts), CodeChange.id)
                .limit(1_000)
            )
            sessions: dict[str, list[CodeChange]] = {}
            for row in rows:
                assert row.session_id is not None  # noqa: S101 (narrows the type)
                sessions.setdefault(row.session_id, []).append(row)
            return [
                self._batch(db, session_id, changes)
                for session_id, found in sessions.items()
                if (changes := self._only_once(db, session_id, found))
                and (changes[-1].ts <= moment - QUIET or changes[0].ts <= moment - LONGEST)
            ]

    @staticmethod
    def _only_once(db: DbSession, session_id: str, changes: list[CodeChange]) -> list[CodeChange]:
        """Without commits of files that were looked at when the agent wrote them."""
        written = set(
            db.exec(
                select(CodeChange.file_path)
                .where(CodeChange.session_id == session_id)
                .where(CodeChange.capture_point == CapturePoint.AGENT_HOOK)
            )
        )
        return [
            one
            for one in changes
            if one.capture_point is not CapturePoint.GIT_HOOK or one.file_path not in written
        ]

    @staticmethod
    def _batch(db: DbSession, session_id: str, changes: list[CodeChange]) -> Batch:
        taken: list[CodeChange] = []
        size = 0
        for one in changes[:MOST_FILES]:
            size += len(one.diff_redacted)
            if taken and size > MAX_DIFFS:
                break  # next time
            taken.append(one)
        prompts = db.exec(
            select(TaskPrompt.prompt_redacted)
            .where(TaskPrompt.session_id == session_id, TaskPrompt.ts <= taken[-1].ts)
            .order_by(col(TaskPrompt.ts).desc())
            .limit(MOST_PROMPTS)
        ).all()
        files = {one.id: one.file_path for one in taken}
        findings = db.exec(select(CodeFinding).where(col(CodeFinding.change_id).in_(files)))
        return Batch(
            session_id,
            [
                Shown(one.id, one.file_path, one.zones, one.diff_redacted[:MAX_DIFFS])
                for one in taken
            ],
            [prompt for prompt in reversed(prompts) if prompt],
            [
                {
                    "class": one.class_code,
                    "file": files[one.change_id],
                    "line": one.line_start,
                    "finding": one.explanation,
                }
                for one in findings
            ],
        )

    def failed(self, batch: Batch, problem: str, *, model: str, characters: int = 0) -> None:
        """So that people can see that nothing was reviewed. It is not tried again."""
        with self._write() as db:
            self._note(db, batch, CodeReview(
                session_id=batch.session_id, model=model, characters=characters, problem=problem
            ))  # fmt: skip

    @staticmethod
    def _note(db: DbSession, batch: Batch, review: CodeReview) -> list[CodeChange]:
        db.add(review)
        db.flush()
        found = []
        for shown in batch.changes:
            change = db.get(CodeChange, shown.id)
            if change is not None:
                change.review_id = review.id
                db.add(change)
                found.append(change)
        return found

    def answered(self, batch: Batch, verdict: Verdict, *, model: str, characters: int) -> None:
        with self._write() as db:
            changes = self._note(db, batch, CodeReview(
                session_id=batch.session_id,
                model=model,
                characters=characters,
                in_scope=verdict.in_scope,
                confidence=Confidence(verdict.confidence),
                discarded=verdict.discarded,
            ))  # fmt: skip
            by_id = {change.id: change for change in changes}
            for claim in verdict.claims:
                if change := by_id.get(claim.change_id):
                    self._believe(db, change, claim, verdict.confidence)

    def _believe(self, db: DbSession, change: CodeChange, claim: Claim, confidence: str) -> None:
        same = self._same(db, change, claim)
        if same is not None:
            if same.ai_note is None:
                same.ai_note = claim.text
                if confidence != "low":
                    # One step, and never to critical: that is for what is certain.
                    same.severity = Severity(_HIGHER.get(same.severity, same.severity))
                    same.confidence = Confidence(_SURER[same.confidence])
                db.add(same)
                self._engine.raise_code(db, same)
            return
        rule = NOT_ASKED if claim.class_hint is None else SUSPICIOUS
        if self._excepted(db, change, rule.id):
            return
        kind = f" (like {claim.class_hint})" if claim.class_hint else ""
        where = f"line {claim.first}" if claim.first == claim.last else (
            f"lines {claim.first} to {claim.last}"
        )  # fmt: skip
        finding = CodeFinding(
            change_id=change.id,
            class_code=rule.class_code,
            rule_id=rule.id,
            severity=Severity(rule.severity),
            # It cannot show that it is right, however sure it is.
            confidence=Confidence("low" if confidence == "low" else rule.confidence),
            line_start=claim.first,
            line_end=claim.last,
            explanation=f"{where} of {change.file_path}{kind}: {claim.text.rstrip('.')}",
            ai_note=claim.text,
            fix_hint=rule.advice,
            cwe_ids=list(rule.cwe),
            attack_ids=list(rule.attack),
            source=FindingSource.AI_REVIEWER,
        )
        db.add(finding)
        db.flush()
        agent = db.get(Agent, change.agent_id) if change.agent_id else None
        repo = db.get(Repo, change.repo_id)
        self._engine.report_code(
            db,
            change,
            finding,
            title=rule.title,
            agent=agent.name if agent else "Someone",
            repo=repo.name if repo else "a repository",
        )

    @staticmethod
    def _same(db: DbSession, change: CodeChange, claim: Claim) -> CodeFinding | None:
        """What something else found about these lines."""
        class_code = claim.class_hint or NOT_ASKED.class_code
        for one in db.exec(
            select(CodeFinding)
            .where(CodeFinding.change_id == change.id, CodeFinding.class_code == class_code)
            .where(CodeFinding.source != FindingSource.AI_REVIEWER)
        ):
            first = one.line_start
            if first is None or (
                first <= claim.last and claim.first <= max(first, one.line_end or first)
            ):
                return one
        return None

    @staticmethod
    def _excepted(db: DbSession, change: CodeChange, rule_id: str) -> bool:
        config = db.get(CodeGuardConfig, change.repo_id)
        moment = now()
        return config is not None and any(
            str(one["rule"]) in (rule_id, rule_id.partition(".")[0])
            and datetime.fromisoformat(str(one["expires_at"])) > moment
            and zones.matches(zones.normalize(change.file_path), str(one["path"]).lower())
            for one in config.suppressions
        )
