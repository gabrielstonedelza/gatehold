"""Detection endpoints."""

from datetime import datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, status
from pydantic import AwareDatetime, BaseModel, ConfigDict
from sqlmodel import case, col, func, select

from gatehold.api.auth import Analyst, Viewer
from gatehold.api.inventory import Db, Limit, Offset
from gatehold.engine.engine import CLASSES, INJECTION_WINDOW
from gatehold.events import Confidence, Event, Severity
from gatehold.store.inventory import NotFoundError
from gatehold.store.models import Detection, DetectionStatus
from gatehold.store.store import Store

router = APIRouter(prefix="/detections")


class DetectionView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    ts: datetime
    updated_at: datetime
    occurrences: int
    class_code: str
    rule: str
    severity: Severity
    confidence: Confidence
    title: str
    status: DetectionStatus
    agent_id: str | None
    server_id: str | None
    session_id: str | None
    tool_name: str | None
    case_id: str | None


class DetectionDetail(DetectionView):
    class_name: str
    explanation: str
    excerpt: str
    atlas_ids: list[str]
    owasp_ids: list[str]
    recommended_action: str
    evidence_event_ids: list[str]
    evidence: list[Event]
    """Oldest first. Events past retention are missing."""


class RuleStats(BaseModel):
    """How reliable a rule has been here. Nothing of this leaves the installation."""

    rule: str
    detections: int
    false_positives: int
    false_positive_rate: float


class StatusChange(BaseModel):
    status: DetectionStatus


def find_evidence(store: Store, detection: Detection) -> list[Event]:
    """Oldest first. Events past retention are missing."""
    if not detection.agent_id:
        return []
    return store.events.find(
        detection.evidence_event_ids,
        detection.agent_id,
        detection.ts - INJECTION_WINDOW - timedelta(minutes=1),
        detection.updated_at,
    )


@router.get("")
def list_detections(
    _: Viewer,
    db: Db,
    status: DetectionStatus | None = None,
    severity: Annotated[list[Severity] | None, Query()] = None,
    class_code: str | None = None,
    agent_id: str | None = None,
    case_id: str | None = None,
    rule: str | None = None,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    limit: Limit = 100,
    offset: Offset = 0,
) -> list[DetectionView]:
    """Most recently active first."""
    query = select(Detection).order_by(col(Detection.updated_at).desc(), Detection.id)
    for column, wanted in (
        (Detection.status, status),
        (Detection.class_code, class_code),
        (Detection.agent_id, agent_id),
        (Detection.case_id, case_id),
        (Detection.rule, rule),
    ):
        if wanted is not None:
            query = query.where(col(column) == wanted)
    if since:
        query = query.where(col(Detection.ts) >= since)
    if until:
        query = query.where(col(Detection.ts) < until)
    if severity:
        query = query.where(col(Detection.severity).in_(severity))
    return [DetectionView.model_validate(row) for row in db.exec(query.limit(limit).offset(offset))]


@router.get("/rules")
def rule_stats(_: Viewer, db: Db) -> list[RuleStats]:
    wrong = func.sum(case((col(Detection.status) == DetectionStatus.FALSE_POSITIVE, 1), else_=0))
    rows = db.exec(
        select(Detection.rule, func.count(), wrong)
        .group_by(Detection.rule)
        .order_by(Detection.rule)
    )
    return [
        RuleStats(
            rule=rule,
            detections=total,
            false_positives=false,
            false_positive_rate=false / total,
        )
        for rule, total, false in rows
    ]


@router.get("/{detection_id}")
def get_detection(detection_id: str, _: Viewer, db: Db, request: Request) -> DetectionDetail:
    detection = db.get(Detection, detection_id)
    if detection is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    about = CLASSES[detection.class_code]
    return DetectionDetail(
        **detection.model_dump(),
        class_name=about.name,
        recommended_action=about.action,
        evidence=find_evidence(request.app.state.store, detection),
    )


@router.patch("/{detection_id}")
def set_detection_status(
    detection_id: str, change: StatusChange, principal: Analyst, db: Db, request: Request
) -> DetectionDetail:
    """Mark a detection as resolved or as a false positive, or reopen it."""
    store: Store = request.app.state.store
    try:
        store.set_detection_status(detection_id, change.status, actor=principal.actor)
    except NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from None
    return get_detection(detection_id, principal, db, request)
