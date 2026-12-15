"""Authenticator codes, and agents that identify themselves with enrollment tokens."""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from gatehold import totp
from gatehold.api.app import create_app
from gatehold.config import Settings
from gatehold.events import Direction, Event, EventBatch, SessionInfo, Transport
from gatehold.store import tokens
from gatehold.store.models import now
from tests.unit.test_inventory import client

__all__ = ["client"]  # a fixture

# RFC 6238, appendix B, with SHA-1 and its key "12345678901234567890".
RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # noqa: S105 (published test key)


@pytest.mark.parametrize(
    ("at", "code"),
    [(59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")],
)
def test_codes_match_the_standard(at: int, code: str) -> None:
    assert totp.code(RFC_SECRET, totp.now_step(at)) == code


def test_codes_are_accepted_once_and_near_now() -> None:
    at = 1234567890
    step = totp.now_step(at)
    assert totp.match(RFC_SECRET, "005 924", None, at) == step
    assert totp.match(RFC_SECRET, "005924", step, at) is None  # used
    assert totp.match(RFC_SECRET, totp.code(RFC_SECRET, step + 1), None, at) == step + 1
    assert totp.match(RFC_SECRET, totp.code(RFC_SECRET, step + 2), None, at) is None
    assert totp.match(RFC_SECRET, totp.code(RFC_SECRET, step - 2), None, at) is None
    for wrong in ("", "12345", "1234567", "abcdef"):
        assert totp.match(RFC_SECRET, wrong, None, at) is None


def batch(agent_id: str = "claude-code-1234abcd") -> str:
    info = SessionInfo(
        session_id="s1",
        agent_id=agent_id,
        agent_name="claude-code",
        host="laptop",
        server_id="m",
        server_name="mail",
        transport=Transport.STDIO,
        target="mail-server",
    )
    event = Event(
        ts=datetime.now(UTC),
        session_id="s1",
        agent_id=agent_id,
        server_id="m",
        direction=Direction.REQUEST,
        method="ping",
    )
    return EventBatch(events=[event], sessions=[info]).model_dump_json()


def test_enrolled_agents_are_known_by_their_token(client: TestClient, settings: Settings) -> None:
    made = client.post("/api/enrollment", json={"agent_name": "billing-bot"})
    assert made.status_code == 201, made.text
    secret = made.json()["secret"]
    assert secret.startswith("gae_") and made.json()["header"] == "x-gatehold-enrollment"
    wrapper = {"Authorization": f"Bearer {settings.load_ingest_token()}"}

    # Whatever the wrapper says, the token decides who it is.
    enrolled = {**wrapper, "X-Gatehold-Enrollment": secret}
    assert client.post("/api/ingest", content=batch(), headers=enrolled).status_code == 204
    (agent,) = client.get("/api/agents").json()
    assert agent["name"] == "billing-bot" and agent["enrolled"] is True
    assert agent["id"] == tokens.enrolled_id("billing-bot", made.json()["enrollment"]["id"])
    store = client.app.state.store  # type: ignore[attr-defined]
    assert {event.agent_id for event in store.events.recent()} == {agent["id"]}
    (listed,) = client.get("/api/enrollment").json()["tokens"]
    assert listed["used_at"] and listed["agent_id"] == agent["id"]
    assert "secret" not in listed and secret not in str(client.get("/api/audit").json())

    # Others cannot speak for it.
    forged = client.post("/api/ingest", content=batch(agent["id"]), headers=wrapper)
    assert forged.status_code == 403
    wrong = {**wrapper, "X-Gatehold-Enrollment": "gae_wrong"}
    assert client.post("/api/ingest", content=batch(), headers=wrong).status_code == 401

    assert client.delete(f"/api/enrollment/{listed['id']}").status_code == 204
    assert client.post("/api/ingest", content=batch(), headers=enrolled).status_code == 401


def test_enrollment_tokens_can_expire(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    made = client.post("/api/enrollment", json={"agent_name": "x", "expires_in_days": 1}).json()
    store = client.app.state.store  # type: ignore[attr-defined]
    assert store.enrollment.find(made["secret"])
    monkeypatch.setattr(tokens, "now", lambda: now() + timedelta(days=1, seconds=1))
    assert store.enrollment.find(made["secret"]) is None


def test_agents_without_a_token_can_be_tagged(settings: Settings) -> None:
    settings.unenrolled_clients = "tag"
    with TestClient(create_app(settings)) as app:
        wrapper = {"Authorization": f"Bearer {settings.load_ingest_token()}"}
        assert app.post("/api/ingest", content=batch(), headers=wrapper).status_code == 204
        app.headers["Authorization"] = f"Bearer {settings.load_admin_token()}"
        assert app.get("/api/agents").json()[0]["enrolled"] is False
        assert app.get("/api/enrollment").json()["unenrolled_clients"] == "tag"
