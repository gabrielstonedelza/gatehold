"""How each receiver wants what it is sent."""

import json
import re
import socket
from datetime import UTC, datetime
from typing import Any

from gatehold import __version__
from gatehold.events import Severity

Item = dict[str, Any]
"""Has an ``id``, the same if it is sent twice, and a ``type``, ``ts``, ``url`` and ``data``."""

SEVERITIES = {
    Severity.INFO: 1,
    Severity.LOW: 3,
    Severity.MEDIUM: 5,
    Severity.HIGH: 8,
    Severity.CRITICAL: 10,
}
HOST = re.sub(r"[^A-Za-z0-9._-]", "-", socket.gethostname())[:255] or "gatehold"
LONGEST = 1000
"""Characters of one CEF value. Receivers cut off long lines, or split them."""


def test_item(url: str) -> Item:
    return {
        "id": f"test-{datetime.now(UTC):%Y%m%dT%H%M%S%f}",
        "type": "test",
        "ts": datetime.now(UTC).isoformat(),
        "url": url,
        "data": {"title": "Test event from Gatehold", "severity": Severity.INFO.value},
    }


def to_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def webhook(items: list[Item]) -> bytes:
    return to_json({"source": "gatehold", "version": __version__, "items": items}).encode()


def hec(items: list[Item], index: str | None) -> bytes:
    """Splunk takes several events after each other, without anything in between."""
    return "\n".join(
        to_json(
            {
                "time": f"{datetime.fromisoformat(item['ts']).timestamp():.3f}",
                "host": HOST,
                "source": "gatehold",
                "sourcetype": f"gatehold:{item['type'].split('.')[0]}",
                **({"index": index} if index else {}),
                "event": item,
            }
        )
        for item in items
    ).encode()


def _clean(value: object) -> str:
    """Without line breaks and other control characters, which could pass for another entry."""
    text = " ".join("".join(c if c.isprintable() else " " for c in str(value)).split())
    return text if len(text) <= LONGEST else text[: LONGEST - 1] + "…"


def _header(value: object) -> str:
    return _clean(value).replace("\\", "\\\\").replace("|", "\\|")


def _extension(value: object) -> str:
    return _clean(value).replace("\\", "\\\\").replace("=", "\\=")


def cef(item: Item) -> str:
    """Common Event Format."""
    data = item["data"]
    kind = item["type"]
    about = kind.split(".")[0]
    title = data.get("title") or f"{data.get('method')} {data.get('tool_name') or ''}"
    severity = data.get("severity")
    if severity is None:  # a message
        severity = {"block": Severity.MEDIUM, "alert": Severity.LOW}.get(
            data.get("policy_decision"), Severity.INFO
        )
    labelled = {
        "agent": data.get("agent_name") or data.get("agent_id"),
        "mcpServer": data.get("server_name") or data.get("server_id"),
        "tool": data.get("tool_name"),
        "session": data.get("session_id"),
        "case": data.get("case_id") or (data.get("id") if about == "case" else None),
        "frameworks": " ".join([*data.get("owasp_ids", []), *data.get("atlas_ids", [])]),
    }
    started = datetime.fromisoformat(data.get("ts") or item["ts"])
    extension: dict[str, object] = {
        "rt": int(datetime.fromisoformat(item["ts"]).timestamp() * 1000),
        "start": int(started.timestamp() * 1000),
        "dvchost": HOST,
        "externalId": data.get("id") or item["id"],
        "cat": kind,
        "act": data.get("policy_decision"),
        "outcome": data.get("status"),
        "cnt": data.get("occurrences"),
        "msg": data.get("explanation") or data.get("summary"),
        "request": item["url"],
    }
    for number, (label, value) in enumerate(labelled.items(), 1):
        if value:
            extension |= {f"cs{number}Label": label, f"cs{number}": value}
    header = "|".join(
        _header(value)
        for value in (
            "Gatehold",
            "Gatehold",
            __version__,
            data.get("class_code") or kind,
            title,
            SEVERITIES[Severity(severity)],
        )
    )
    rest = " ".join(
        f"{key}={_extension(value)}" for key, value in extension.items() if value not in (None, "")
    )
    return f"CEF:0|{header}|{rest}"


def syslog(item: Item) -> str:
    """One line with a header after RFC 5424."""
    # Facility 13 is "log audit". Severity 4 is a warning, 6 is information.
    severity = item["data"].get("severity")
    level = 4 if severity in (Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL) else 6
    ts = datetime.fromisoformat(item["ts"]).astimezone(UTC)
    when = f"{ts:%Y-%m-%dT%H:%M:%S}.{ts.microsecond:06d}Z"
    return f"<{13 * 8 + level}>1 {when} {HOST} gatehold - - - {cef(item)}"
