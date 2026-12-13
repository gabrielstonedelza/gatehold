"""The audit log."""

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Query
from pydantic import BaseModel, ConfigDict
from sqlmodel import col, select

from gatehold.api.auth import Admin
from gatehold.api.inventory import Db, Limit
from gatehold.store import audit
from gatehold.store.models import AuditLog

router = APIRouter(prefix="/audit")


class Entry(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ts: datetime
    actor: str
    action: str
    target: str
    detail: dict[str, Any]
    hash: str


class VerificationView(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    ok: bool
    entries: int
    broken_at: int | None
    last_hash: str
    """Keep it somewhere else. If a later log does not contain it, the log was replaced."""


@router.get("")
def list_entries(
    _: Admin,
    db: Db,
    actor: str | None = None,
    action: str | None = None,
    target: str | None = None,
    before: Annotated[int | None, Query(description="Only entries older than this id.")] = None,
    limit: Limit = 100,
) -> list[Entry]:
    """Newest first."""
    query = select(AuditLog).order_by(col(AuditLog.id).desc()).limit(limit)
    for column, wanted in (
        (AuditLog.actor, actor),
        (AuditLog.action, action),
        (AuditLog.target, target),
    ):
        if wanted is not None:
            query = query.where(col(column) == wanted)
    if before is not None:
        query = query.where(col(AuditLog.id) < before)
    return [Entry.model_validate(row) for row in db.exec(query)]


@router.get("/verify")
def verify(_: Admin, db: Db) -> VerificationView:
    """Check that nothing was changed, inserted or removed."""
    found = audit.verify(db)
    return VerificationView(
        ok=found.broken_at is None,
        entries=found.entries,
        broken_at=found.broken_at,
        last_hash=found.last_hash,
    )
