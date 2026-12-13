"""Cases: detections that are investigated together (NIST SP 800-61)."""

from collections.abc import Sequence
from typing import Any

from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.events import Severity
from gatehold.proxy.redact import Redactor
from gatehold.store import audit
from gatehold.store.accounts import ConflictError
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import (
    Case,
    CaseNote,
    CaseStatus,
    Detection,
    DetectionStatus,
    Role,
    User,
    now,
)
from gatehold.store.writer import Writer

_RANK = {severity: rank for rank, severity in enumerate(reversed(Severity))}
_ENDED = (CaseStatus.RESOLVED, CaseStatus.CLOSED)


def _may_follow(before: CaseStatus, after: CaseStatus) -> bool:
    """Steps may be skipped or repeated, but a case is closed only once it is resolved, is never
    new again, and is reopened by investigating it again."""
    if after is CaseStatus.NEW:
        return False
    if after is CaseStatus.CLOSED:
        return before is CaseStatus.RESOLVED
    return before is not CaseStatus.CLOSED or after is CaseStatus.INVESTIGATING


def _safe(text: str) -> str:
    """People paste what they found, including secrets."""
    return Redactor().text(text)


class Cases:
    def __init__(self, write: Writer) -> None:
        self._write = write

    def create(
        self,
        title: str,
        *,
        severity: Severity | None,
        summary: str,
        detection_ids: Sequence[str],
        actor: str,
    ) -> str:
        with self._write() as db:
            case = Case(
                title=_safe(title), severity=severity or Severity.INFO, summary=_safe(summary)
            )
            db.add(case)
            db.flush()
            detections = self._attach(db, case, detection_ids)
            if severity is None:
                case.severity = max(
                    (detection.severity for detection in detections),
                    key=_RANK.__getitem__,
                    default=Severity.MEDIUM,
                )
                db.add(case)
            audit.record(
                db, actor, "case.create", f"case:{case.id}", detections=[d.id for d in detections]
            )
            return case.id

    @staticmethod
    def _attach(db: DbSession, case: Case, detection_ids: Sequence[str]) -> list[Detection]:
        detections = []
        for detection_id in dict.fromkeys(detection_ids):
            detection = db.get(Detection, detection_id)
            if detection is None:
                raise NotFoundError
            if detection.case_id not in (None, case.id):
                raise ConflictError(f"Detection {detection_id} is already part of another case.")
            detection.case_id = case.id
            db.add(detection)
            detections.append(detection)
        return detections

    @staticmethod
    def _get(db: DbSession, case_id: str) -> Case:
        case = db.get(Case, case_id)
        if case is None:
            raise NotFoundError
        case.updated_at = max(case.updated_at, now())
        db.add(case)
        return case

    def update(self, case_id: str, changes: dict[str, Any], *, actor: str) -> None:
        """``changes`` may have a title, severity, status, assignee and summary."""
        with self._write() as db:
            case = self._get(db, case_id)
            said: dict[str, Any] = {}
            for name in ("title", "summary"):
                if name in changes:
                    changes[name] = _safe(changes[name])
            for name, value in changes.items():
                before = getattr(case, name)
                if value == before:
                    continue
                if name == "status":
                    if not _may_follow(before, value):
                        raise ConflictError(f"A case cannot go from {before} to {value}.")
                elif name == "assignee" and value is not None:
                    person = db.get(User, value)
                    if person is None or not person.active or person.role is Role.VIEWER:
                        raise ConflictError("Cases can only be assigned to analysts.")
                setattr(case, name, value)
                # Longer texts are in the case itself.
                said[name] = True if name == "summary" else value
                if name in ("status", "severity"):
                    said[f"{name}_before"] = before
            if case.status in _ENDED and "status" in said:
                said["resolved"] = self._resolve(db, case)
            if said:
                audit.record(db, actor, "case.update", f"case:{case_id}", **said)

    @staticmethod
    def _resolve(db: DbSession, case: Case) -> int:
        """What was found has been dealt with. If it happens again, that is a new detection."""
        open_ones = db.exec(
            select(Detection).where(
                Detection.case_id == case.id, Detection.status == DetectionStatus.OPEN
            )
        ).all()
        for detection in open_ones:
            detection.status = DetectionStatus.RESOLVED
            db.add(detection)
        return len(open_ones)

    def add_detections(self, case_id: str, detection_ids: Sequence[str], *, actor: str) -> None:
        with self._write() as db:
            case = self._get(db, case_id)
            if case.status in _ENDED:
                raise ConflictError("Reopen the case first.")
            for detection in self._attach(db, case, detection_ids):
                if _RANK[detection.severity] > _RANK[case.severity]:
                    case.severity = detection.severity
            audit.record(
                db, actor, "case.add_detections", f"case:{case_id}", detections=[*detection_ids]
            )

    def remove_detection(self, case_id: str, detection_id: str, *, actor: str) -> None:
        with self._write() as db:
            self._get(db, case_id)
            detection = db.get(Detection, detection_id)
            if detection is None or detection.case_id != case_id:
                raise NotFoundError
            detection.case_id = None
            db.add(detection)
            audit.record(
                db, actor, "case.remove_detection", f"case:{case_id}", detection=detection_id
            )

    def set_ai_summary(self, case_id: str, text: str | None, model: str | None) -> None:
        """Whoever asked for it is noted with the request itself."""
        with self._write() as db:
            case = self._get(db, case_id)
            case.ai_summary = text
            case.ai_summary_model = model if text else None
            case.ai_summary_at = now() if text else None

    def remove_ai_summary(self, case_id: str, *, actor: str) -> None:
        with self._write() as db:
            case = self._get(db, case_id)
            case.ai_summary = case.ai_summary_model = case.ai_summary_at = None
            audit.record(db, actor, "case.remove_ai_summary", f"case:{case_id}")

    def add_note(self, case_id: str, body: str, *, author: str | None, actor: str) -> str:
        with self._write() as db:
            self._get(db, case_id)
            note = CaseNote(case_id=case_id, author=author, body=_safe(body))
            db.add(note)
            audit.record(db, actor, "case.add_note", f"case:{case_id}", note=note.id)
            return note.id


def notes(db: DbSession, case_id: str) -> list[tuple[CaseNote, str]]:
    """With the authors' addresses, oldest first."""
    rows = db.exec(
        select(CaseNote, User.email)
        .join(User, col(CaseNote.author) == User.id, isouter=True)
        .where(CaseNote.case_id == case_id)
        .order_by(col(CaseNote.created_at), col(CaseNote.id))
    )
    return [(note, email or "admin-token") for note, email in rows]
