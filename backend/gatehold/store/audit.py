"""The audit log: who changed what. Each entry contains the hash of the one before it, so that
changing, inserting or removing one breaks every hash after it.

Someone who can write to the database could recompute the whole chain. Every hash is therefore also
written to the server's own log. Compare it with one that was kept elsewhere to be certain.
"""

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC
from typing import Any

from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.store.models import AuditLog, now

START = "0" * 64


def _hash(entry: AuditLog) -> str:
    content = [
        entry.id,
        entry.ts.astimezone(UTC).isoformat(timespec="microseconds"),
        entry.actor,
        entry.action,
        entry.target,
        entry.detail,
        entry.hash_prev,
    ]
    text = json.dumps(content, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def record(db: DbSession, actor: str, action: str, target: str, **detail: Any) -> None:
    """Add an entry as part of the change that it describes, so that neither exists alone."""
    last = db.exec(select(AuditLog).order_by(col(AuditLog.id).desc())).first()
    entry = AuditLog(
        id=(last.id or 0) + 1 if last else 1,
        ts=now(),
        actor=actor,
        action=action,
        target=target,
        detail=detail,
        hash_prev=last.hash if last else START,
        hash="",
    )
    entry.hash = _hash(entry)
    db.add(entry)
    db.flush()
    said = {"id": entry.id, "actor": actor, "action": action, "target": target, "hash": entry.hash}
    db.info.setdefault("audited", []).append(said)  # for ``Writer`` to log


@dataclass(frozen=True)
class Verification:
    entries: int
    broken_at: int | None
    """The first entry that is not what was recorded, or that has another one missing before it."""
    last_hash: str


def verify(db: DbSession) -> Verification:
    expected_id, previous = 1, START
    for entry in db.exec(
        select(AuditLog).order_by(col(AuditLog.id)).execution_options(yield_per=500)
    ):
        if (entry.id, entry.hash_prev, entry.hash) != (expected_id, previous, _hash(entry)):
            return Verification(expected_id - 1, entry.id, previous)
        expected_id, previous = expected_id + 1, entry.hash
    return Verification(expected_id - 1, None, previous)
