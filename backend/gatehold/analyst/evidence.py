"""What a model is told about a case or a detection: only what was asked about, and only what it
needs. People's addresses and the names of computers stay here."""

from typing import Any

from sqlmodel import Session as DbSession
from sqlmodel import col, select

from gatehold.analyst.cited import Refs
from gatehold.engine.engine import CLASSES
from gatehold.events import Event, Severity
from gatehold.proxy.redact import Redactor
from gatehold.store.cases import notes
from gatehold.store.models import Agent, Case, Detection, McpServer

MAX_DETECTIONS = 40
MAX_MESSAGES = 60
MAX_NOTES = 30
MAX_CONTENT = 1500
"""Characters of each piece of recorded content."""

_WORST_FIRST = list(Severity)


def _cut(text: str) -> str:
    return text if len(text) <= MAX_CONTENT else text[:MAX_CONTENT] + "…[cut]"


class Names:
    def __init__(self, db: DbSession) -> None:
        self._db = db

    def agent(self, agent_id: str | None) -> str | None:
        found = self._db.get(Agent, agent_id) if agent_id else None
        return found.name if found else None

    def server(self, server_id: str | None) -> str | None:
        found = self._db.get(McpServer, server_id) if server_id else None
        return found.name if found else None


def _detection(names: Names, row: Detection, *, content: bool, ref: str) -> dict[str, Any]:
    about = CLASSES[row.class_code]
    return {
        "ref": ref,
        "class": f"{row.class_code} {about.name}",
        "title": row.title,
        "explanation": row.explanation,
        "severity": row.severity.value,
        "confidence": row.confidence.value,
        "status": row.status.value,
        "first_seen": f"{row.ts:%Y-%m-%d %H:%M:%S} UTC",
        "last_seen": f"{row.updated_at:%Y-%m-%d %H:%M:%S} UTC",
        "occurrences": row.occurrences,
        "agent": names.agent(row.agent_id),
        "server": names.server(row.server_id),
        "tool": row.tool_name,
        "frameworks": [*row.owasp_ids, *row.atlas_ids],
        "recommended_action": about.action,
        **({"excerpt": _cut(row.excerpt)} if content and row.excerpt else {}),
    }


def _message(names: Names, event: Event, *, content: bool, ref: str) -> dict[str, Any]:
    recorded = {"arguments": event.args_redacted, "result": event.result_redacted}
    return {
        "ref": ref,
        "time": f"{event.ts:%Y-%m-%d %H:%M:%S} UTC",
        "agent": names.agent(event.agent_id),
        "server": names.server(event.server_id),
        "tool": event.tool_name,
        "method": event.method,
        "direction": event.direction.value,
        "decision": event.policy_decision.value,
        "tags": event.sensitivity_tags,
        **({k: _cut(v) for k, v in recorded.items() if v} if content else {}),
    }


def _safe(data: dict[str, Any]) -> dict[str, Any]:
    """All of it was redacted before it was stored. This looks again with the rules of today."""
    result: dict[str, Any] = Redactor().value(data)
    return result


def about_detection(
    db: DbSession, row: Detection, evidence: list[Event], *, content: bool
) -> tuple[dict[str, Any], Refs]:
    names = Names(db)
    shown = evidence[:MAX_MESSAGES]
    refs: Refs = {"D1": ("detection", row.id)}
    refs |= {f"M{n}": ("event", event.id) for n, event in enumerate(shown, 1)}
    data = {
        "detection": _detection(names, row, content=content, ref="D1"),
        "messages": [
            _message(names, event, content=content, ref=f"M{n}") for n, event in enumerate(shown, 1)
        ],
    }
    return _safe(data), refs


def case_detections(db: DbSession, case: Case) -> tuple[list[Detection], int]:
    """The most serious ones, in the order in which they happened, and how many there are."""
    rows = list(db.exec(select(Detection).where(col(Detection.case_id) == case.id)))
    worst = sorted(rows, key=lambda row: (_WORST_FIRST.index(row.severity), row.ts))
    return sorted(worst[:MAX_DETECTIONS], key=lambda row: row.ts), len(rows)


def about_case(
    db: DbSession,
    case: Case,
    detections: list[Detection],
    total: int,
    evidence: list[Event],
    *,
    content: bool,
) -> tuple[dict[str, Any], Refs]:
    names = Names(db)
    written = notes(db, case.id)
    given = evidence[:MAX_MESSAGES]
    refs: Refs = {f"D{n}": ("detection", row.id) for n, row in enumerate(detections, 1)}
    refs |= {f"M{n}": ("event", event.id) for n, event in enumerate(given, 1)}
    left_out = []
    for shown, number, what in (
        (len(detections), total, "detections"),
        (MAX_MESSAGES, len(evidence), "messages"),
        (MAX_NOTES, len(written) if content else 0, "notes"),
    ):
        if number > shown:
            left_out.append(f"{number - shown} of {number} {what}")
    data = _safe(
        {
            "case": {
                "title": case.title,
                "severity": case.severity.value,
                "status": case.status.value,
                "opened": f"{case.created_at:%Y-%m-%d %H:%M:%S} UTC",
                **({"summary": _cut(case.summary)} if content and case.summary else {}),
            },
            "detections": [
                _detection(names, row, content=content, ref=f"D{n}")
                for n, row in enumerate(detections, 1)
            ],
            "messages": [
                _message(names, event, content=content, ref=f"M{n}")
                for n, event in enumerate(given, 1)
            ],
            **(
                {"notes": [_cut(note.body) for note, _ in written[-MAX_NOTES:]]}
                if content and written
                else {}
            ),
            **({"left_out": left_out} if left_out else {}),
        }
    )
    return data, refs
