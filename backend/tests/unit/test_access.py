"""Who may do what, for every endpoint there is."""

from typing import Any

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from gatehold.api.auth import COOKIE
from gatehold.config import Settings
from gatehold.store.models import Role
from tests.unit.people import person, visitor
from tests.unit.test_inventory import client

__all__ = ["client"]  # a fixture

PUBLIC, WRAPPER, PERSON = "public", "wrapper", "person"
VIEWER, ANALYST, ADMIN = Role.VIEWER, Role.ANALYST, Role.ADMIN
RANK = [VIEWER, ANALYST, ADMIN]

ACCESS: dict[str, str] = {
    "GET /api/health": PUBLIC,
    "POST /api/ingest": WRAPPER,
    "GET /api/policies/snapshot": WRAPPER,
    "GET /api/auth/state": PUBLIC,
    "POST /api/auth/setup": PUBLIC,
    "POST /api/auth/login": PUBLIC,
    "POST /api/auth/accept-invite": PUBLIC,
    "POST /api/auth/passkey-login/options": PUBLIC,
    "POST /api/auth/passkey-login": PUBLIC,
    "GET /api/auth/me": VIEWER,
    "POST /api/auth/logout": PERSON,
    "POST /api/auth/password": PERSON,
    "GET /api/auth/passkeys": PERSON,
    "POST /api/auth/passkeys/options": PERSON,
    "POST /api/auth/passkeys": PERSON,
    "DELETE /api/auth/passkeys/{passkey_id}": PERSON,
    "GET /api/users": ADMIN,
    "POST /api/users": ADMIN,
    "PATCH /api/users/{user_id}": ADMIN,
    "POST /api/users/{user_id}/invite": ADMIN,
    "GET /api/audit": ADMIN,
    "GET /api/audit/verify": ADMIN,
    "GET /api/agents": VIEWER,
    "GET /api/servers": VIEWER,
    "GET /api/servers/{server_id}": VIEWER,
    "PATCH /api/servers/{server_id}": ADMIN,
    "GET /api/tools": VIEWER,
    "GET /api/tools/{tool_id}": VIEWER,
    "POST /api/tools/{tool_id}/approve": ADMIN,
    "GET /api/detections": VIEWER,
    "GET /api/detections/rules": VIEWER,
    "GET /api/detections/{detection_id}": VIEWER,
    "PATCH /api/detections/{detection_id}": ANALYST,
    "GET /api/cases": VIEWER,
    "GET /api/cases/assignees": VIEWER,
    "GET /api/cases/{case_id}": VIEWER,
    "POST /api/cases": ANALYST,
    "PATCH /api/cases/{case_id}": ANALYST,
    "POST /api/cases/{case_id}/detections": ANALYST,
    "DELETE /api/cases/{case_id}/detections/{detection_id}": ANALYST,
    "POST /api/cases/{case_id}/notes": ANALYST,
    "GET /api/cases/{case_id}/timeline": VIEWER,
    "GET /api/cases/{case_id}/report": VIEWER,
    "DELETE /api/cases/{case_id}/ai-summary": ANALYST,
    "GET /api/exporters": ADMIN,
    "POST /api/exporters": ADMIN,
    "PUT /api/exporters/{exporter_id}": ADMIN,
    "DELETE /api/exporters/{exporter_id}": ADMIN,
    "POST /api/exporters/{exporter_id}/test": ADMIN,
    "GET /api/export": ANALYST,
    "GET /api/analyst": VIEWER,
    "PUT /api/analyst": ADMIN,
    "DELETE /api/analyst": ADMIN,
    "POST /api/analyst/preview": ANALYST,
    "POST /api/analyst/send": ANALYST,
    "GET /api/policies": VIEWER,
    "POST /api/policies/test": ANALYST,
    "PUT /api/policies/{name}": ADMIN,
    "DELETE /api/policies/{name}": ADMIN,
    "GET /api/events": VIEWER,
    "GET /api/events/{event_id}": VIEWER,
    "GET /api/live": VIEWER,
    "GET /api/calls": VIEWER,
    "GET /api/overview": VIEWER,
    "GET /api/search": VIEWER,
    "GET /api/privacy": VIEWER,
    "GET /api/settings": ADMIN,
    "POST /api/policies/validate": VIEWER,
}
ENDLESS = "GET /api/live"  # only tried by those who are refused. Others: see the integration tests


def send(browser: TestClient, endpoint: str, **more: Any) -> int:
    method, path = endpoint.split()
    for name in ("server", "tool", "detection", "case", "event", "user", "passkey", "exporter"):
        path = path.replace(f"{{{name}_id}}", "nothing")
    path = path.replace("{name}", "nothing")
    if path.endswith("/snapshot"):
        path += "?server_id=nothing"
    json: dict[str, str] | None = {} if method in ("POST", "PUT", "PATCH") else None
    return browser.request(method, path, json=json, **more).status_code


def test_every_endpoint_is_listed_here(client: TestClient) -> None:
    schema = client.get("/api/openapi.json").json()
    found = {
        f"{method.upper()} {path}"
        for path, methods in schema["paths"].items()
        if path.startswith("/api/")
        for method in methods
    }
    assert found == set(ACCESS)
    hidden = [
        route.path
        for route in client.app.routes  # type: ignore[attr-defined]
        if isinstance(route, APIRoute) and not route.include_in_schema
    ]
    assert all(path.startswith("/mcp/") for path in hidden)


def test_nobody_gets_in_without_logging_in(client: TestClient, settings: Settings) -> None:
    stranger, forger = visitor(client), visitor(client)
    forger.cookies.set(COOKIE, "wrong")
    wrapper = {"Authorization": f"Bearer {settings.load_ingest_token()}"}
    for endpoint, access in ACCESS.items():
        if access == PUBLIC:
            continue
        assert send(stranger, endpoint) == 401, endpoint
        for bad in ("Bearer ", "Bearer wrong", "Basic x"):
            assert send(stranger, endpoint, headers={"Authorization": bad}) == 401, endpoint
        assert send(forger, endpoint) == 401, endpoint
        if access != WRAPPER:
            assert send(stranger, endpoint, headers=wrapper) == 401, endpoint


@pytest.mark.parametrize("role", RANK)
def test_each_role_can_do_exactly_what_it_should(client: TestClient, role: Role) -> None:
    browser = person(client, role)
    for endpoint, access in ACCESS.items():
        if access in (PUBLIC, WRAPPER) or endpoint == "POST /api/auth/logout":
            continue
        allowed = access == PERSON or RANK.index(role) >= RANK.index(Role(access))
        if endpoint == ENDLESS and allowed:
            continue
        result = send(browser, endpoint)
        if allowed:
            assert result not in (401, 403) or endpoint == "POST /api/auth/password", endpoint
        else:
            assert result == 403, endpoint
    assert send(browser, "POST /api/auth/logout") == 204


def test_people_cannot_act_as_wrappers(client: TestClient) -> None:
    admin = person(client, ADMIN)
    for endpoint, access in ACCESS.items():
        if access == WRAPPER:
            assert send(admin, endpoint) == 401


def test_other_websites_cannot_use_a_login(client: TestClient) -> None:
    admin = person(client, ADMIN)
    del admin.headers["X-Gatehold"]
    for endpoint, access in ACCESS.items():
        if endpoint.startswith("GET") or access == WRAPPER:
            continue
        assert send(admin, endpoint) == 403, endpoint
    assert admin.get("/api/auth/me").status_code == 200


def test_the_token_belongs_to_nobody(client: TestClient) -> None:
    assert client.get("/api/auth/me").json()["email"] is None
    for endpoint, access in ACCESS.items():
        if access == PERSON:
            assert send(client, endpoint) == 403, endpoint


def test_large_bodies_are_refused_before_they_are_read(client: TestClient) -> None:
    stranger = visitor(client)
    assert stranger.post("/api/auth/login", content=b"x" * 1_000_001).status_code == 413

    def chunks() -> Any:
        for _ in range(20):
            yield b"x" * 100_000

    assert stranger.post("/api/auth/login", content=chunks()).status_code == 413


def test_answers_are_not_cached(client: TestClient) -> None:
    response = client.get("/api/agents")
    assert response.headers["cache-control"] == "no-store, no-transform"
    assert response.headers["x-content-type-options"] == "nosniff"


def test_invalid_requests_are_not_repeated(client: TestClient) -> None:
    sent = {"email": "ama@example.com", "password": ["hunter2"], "hunter3": "hunter2"}
    response = client.post("/api/auth/login", json=sent, headers={"X-Gatehold": "1"})
    assert response.status_code == 422
    assert response.json()["detail"][0]["msg"]
    assert "hunter2" not in response.text
