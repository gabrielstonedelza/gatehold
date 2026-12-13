import shutil

from fastapi.testclient import TestClient

from gatehold import __version__
from gatehold.api.app import create_app
from gatehold.config import Settings


def test_health_is_ok(settings: Settings) -> None:
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "version": __version__,
        "components": {"database": "ok", "events": "ok"},
    }


def test_health_reports_a_broken_component_without_details(settings: Settings) -> None:
    with TestClient(create_app(settings)) as client:
        shutil.rmtree(settings.events_dir)
        response = client.get("/api/health")
    assert response.status_code == 503
    assert response.json()["components"] == {"database": "ok", "events": "error"}
    assert str(settings.data_dir) not in response.text


def test_unknown_host_header_is_rejected(settings: Settings) -> None:
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/health", headers={"Host": "evil.example"}).status_code == 400
