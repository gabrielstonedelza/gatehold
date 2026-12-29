import shutil
from datetime import UTC, datetime

from fastapi.testclient import TestClient

from gatehold import __version__
from gatehold.api.app import create_app
from gatehold.config import Settings
from gatehold.events import Direction, Event, EventBatch


def test_health_is_ok(settings: Settings) -> None:
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "version": __version__,
        "components": {
            "database": "ok",
            "events": "ok",
            "storage": "ok",
            "policies": "ok",
            "profiles": "ok",
        },
    }


def test_health_reports_a_broken_component_without_details(settings: Settings) -> None:
    with TestClient(create_app(settings)) as client:
        shutil.rmtree(settings.events_dir)
        response = client.get("/api/health")
    assert response.status_code == 503
    assert response.json()["components"] == {
        "database": "ok",
        "events": "error",
        "storage": "ok",
        "policies": "ok",
        "profiles": "ok",
    }
    assert str(settings.data_dir) not in response.text


def test_unknown_host_header_is_rejected(settings: Settings) -> None:
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/health", headers={"Host": "evil.example"}).status_code == 400


def test_ingest_requires_the_token(settings: Settings) -> None:
    event = Event(
        ts=datetime.now(UTC),
        session_id="s",
        agent_id="a",
        server_id="m",
        direction=Direction.REQUEST,
        method="ping",
    )
    body = EventBatch(events=[event]).model_dump_json()
    with TestClient(create_app(settings)) as client:
        for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": "Bearer "}):
            assert client.post("/api/ingest", content=body, headers=headers).status_code == 401
        headers = {"Authorization": f"Bearer {settings.load_ingest_token()}"}
        assert client.post("/api/ingest", content=body, headers=headers).status_code == 204
        rejected = client.post("/api/ingest", content='{"events": ["private"]}', headers=headers)
        assert rejected.status_code == 422
        assert "private" not in rejected.text
        assert client.app.state.store.events.recent() == [event]  # type: ignore[attr-defined]
