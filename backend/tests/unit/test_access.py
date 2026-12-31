"""Who may do what, for every endpoint there is."""

from typing import Any

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from gatehold.api.auth import COOKIE
from gatehold.config import Settings
from gatehold.control import TokenScope
from gatehold.store.models import Role
from tests.unit.people import person, secure, visitor
from tests.unit.test_inventory import client

__all__ = ["client"]  # a fixture

PUBLIC, WRAPPER, PERSON, TOKEN = "public", "wrapper", "person", "admin token"
VIEWER, ANALYST, ADMIN = Role.VIEWER, Role.ANALYST, Role.ADMIN
RANK = [VIEWER, ANALYST, ADMIN]

ACCESS: dict[str, str] = {
    "GET /api/health": PUBLIC,
    "POST /api/ingest": WRAPPER,
    "GET /api/policies/snapshot": WRAPPER,
    "POST /api/code/sessions": WRAPPER,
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
    "POST /api/auth/setup-token": TOKEN,
    "POST /api/auth/logout-everywhere": PERSON,
    "POST /api/auth/step-up": PERSON,
    "POST /api/auth/step-up/options": PERSON,
    "POST /api/auth/step-up/passkey": PERSON,
    "POST /api/auth/totp": PERSON,
    "POST /api/auth/totp/confirm": PERSON,
    "DELETE /api/auth/totp": PERSON,
    "POST /api/auth/recovery-codes": PERSON,
    "GET /api/tokens": PERSON,
    "POST /api/tokens": PERSON,
    "DELETE /api/tokens/{token_id}": PERSON,
    "GET /api/enrollment": ADMIN,
    "POST /api/enrollment": ADMIN,
    "DELETE /api/enrollment/{token_id}": ADMIN,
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
    "PUT /api/servers/{server_id}/reach": ADMIN,
    "GET /api/policies/repositories": VIEWER,
    "PUT /api/policies/repositories": ADMIN,
    "GET /api/policies/notes": VIEWER,
    "POST /api/policies/notes/{name}/clear": ADMIN,
    "GET /api/policies/{name}/trial": VIEWER,
    "GET /api/tools": VIEWER,
    "GET /api/tools/{tool_id}": VIEWER,
    "POST /api/tools/{tool_id}/approve": ADMIN,
    "POST /api/tools/{tool_id}/reject": ADMIN,
    "GET /api/tool-approvals": VIEWER,
    "GET /api/kill-switches": VIEWER,
    "GET /api/approvals": VIEWER,
    "GET /api/caps": VIEWER,
    "GET /api/pins": VIEWER,
    "PUT /api/pins/{pin_id}": ADMIN,
    "DELETE /api/pins/{pin_id}": ADMIN,
    "POST /api/caps": ADMIN,
    "PUT /api/caps/{cap_id}": ADMIN,
    "DELETE /api/caps/{cap_id}": ADMIN,
    "GET /api/approvals/{request_id}": VIEWER,
    "POST /api/approvals/{request_id}/decide": ANALYST,
    "POST /api/kill-switches": ANALYST,
    "GET /api/aibom": ANALYST,
    "GET /api/simulations": VIEWER,
    "GET /api/simulations/scenarios": VIEWER,
    "GET /api/simulations/{run_id}": VIEWER,
    "POST /api/simulations": ANALYST,
    "GET /api/reports": VIEWER,
    "GET /api/reports/daily": VIEWER,
    "PUT /api/reports/daily": ADMIN,
    "PUT /api/reports/{report_id}/read": PERSON,
    "GET /api/windows": VIEWER,
    "GET /api/look": VIEWER,
    "PUT /api/look": PERSON,
    "DELETE /api/look": PERSON,
    "PUT /api/look/default": ADMIN,
    "GET /api/reports/{report_id}": VIEWER,
    "POST /api/reports": ANALYST,
    "GET /api/templates": VIEWER,
    "GET /api/agents/{agent_id}/template": VIEWER,
    "POST /api/agents/{agent_id}/template": ADMIN,
    "GET /api/agents/{agent_id}/grants": VIEWER,
    "POST /api/agents/{agent_id}/grants": ANALYST,
    "POST /api/grants/{grant_id}/revoke": ANALYST,
    "POST /api/kill-switches/{switch_id}/release": ADMIN,
    "GET /api/access": VIEWER,
    "PUT /api/access": ADMIN,
    "GET /api/agents/{agent_id}/profile": VIEWER,
    "PUT /api/agents/{agent_id}/profile": ADMIN,
    "GET /api/agents/{agent_id}/profile.yaml": VIEWER,
    "PUT /api/agents/{agent_id}/profile.yaml": ADMIN,
    "POST /api/agents/{agent_id}/profile/replay": ANALYST,
    "GET /api/agents/{agent_id}/profile/suggestions": VIEWER,
    "GET /api/agents/{agent_id}/register": VIEWER,
    "PUT /api/agents/{agent_id}/register": ADMIN,
    "POST /api/agents/{agent_id}/register/reviewed": ADMIN,
    "GET /api/detections": VIEWER,
    "GET /api/detections/rules": VIEWER,
    "GET /api/detections/{detection_id}": VIEWER,
    "PATCH /api/detections/{detection_id}": ANALYST,
    "POST /api/code/changes": WRAPPER,
    "POST /api/code/checks": WRAPPER,
    "POST /api/code/calls": WRAPPER,
    "POST /api/code/commands": WRAPPER,
    "POST /api/code/commands/done": WRAPPER,
    "POST /api/code/readings": WRAPPER,
    "POST /api/code/prompts": WRAPPER,
    "POST /api/code/scans/start": WRAPPER,
    "POST /api/code/scans": WRAPPER,
    "GET /api/code/ledger": ANALYST,
    "GET /api/code/overview": VIEWER,
    "GET /api/code/reviewer": VIEWER,
    "PUT /api/code/reviewer": ADMIN,
    "GET /api/code/changes": VIEWER,
    "GET /api/code/changes/{key}": VIEWER,
    "POST /api/code/changes/{key}/override": ANALYST,
    "GET /api/code/settings": VIEWER,
    "PUT /api/code/settings": ADMIN,
    "GET /api/code/checks": VIEWER,
    "GET /api/code/checks/{check_id}": VIEWER,
    "GET /api/code/repos": VIEWER,
    "GET /api/code/repos/{repo_id}": VIEWER,
    "PATCH /api/code/repos/{repo_id}": ADMIN,
    "GET /api/code/repos/{repo_id}/config": VIEWER,
    "PUT /api/code/repos/{repo_id}/config": ADMIN,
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
LEAVING = ("POST /api/auth/logout", "POST /api/auth/logout-everywhere")
STEP_UP = {
    "POST /api/users",
    "PATCH /api/users/{user_id}",
    "POST /api/users/{user_id}/invite",
    "POST /api/tokens",
    "DELETE /api/auth/totp",
    "POST /api/auth/recovery-codes",
    "POST /api/exporters",
    "PUT /api/exporters/{exporter_id}",
    "DELETE /api/exporters/{exporter_id}",
    "PUT /api/analyst",
    "DELETE /api/analyst",
    "POST /api/kill-switches/{switch_id}/release",
    "POST /api/code/changes/{key}/override",
    "PUT /api/code/settings",
    "PUT /api/code/reviewer",
    "PATCH /api/code/repos/{repo_id}",
    "PUT /api/code/repos/{repo_id}/config",
}
"""Need a passkey or an authenticator code from the last few minutes."""


def send(browser: TestClient, endpoint: str, **more: Any) -> int:
    method, path = endpoint.split()
    names = (
        "server",
        "tool",
        "detection",
        "case",
        "event",
        "user",
        "passkey",
        "exporter",
        "token",
        "agent",
        "switch",
        "request",
        "cap",
        "pin",
        "repo",
        "check",
    )
    for name in names:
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


def test_before_setup_only_the_server_token_gets_in(client: TestClient) -> None:
    stranger = visitor(client)
    for endpoint, access in ACCESS.items():
        if access not in (PUBLIC, WRAPPER) and endpoint != ENDLESS:
            assert send(stranger, endpoint) == 503, endpoint
    assert client.get("/api/agents").status_code == 200
    assert stranger.get("/api/auth/state").json()["setup_needed"] is True


def test_nobody_gets_in_without_logging_in(client: TestClient, settings: Settings) -> None:
    person(client, VIEWER)  # Gatehold is set up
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
        if access in (PUBLIC, WRAPPER, TOKEN) or endpoint in LEAVING:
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


def test_the_setup_link_needs_the_token(client: TestClient) -> None:
    assert (
        client.post("/api/auth/setup-token")
        .json()["url"]
        .startswith("http://localhost:7471/setup#token=")
    )
    admin = person(client, ADMIN)
    assert send(admin, "POST /api/auth/setup-token") == 403
    assert client.post("/api/auth/setup-token").status_code == 409


def test_some_changes_need_step_up(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    admin = person(client, ADMIN)
    store = client.app.state.store  # type: ignore[attr-defined]
    with_token = visitor(client)
    _, secret = store.api_tokens.create(
        store.accounts.everyone()[0], "script", TokenScope.ADMIN, None
    )
    with_token.headers["Authorization"] = f"Bearer {secret}"
    for endpoint in STEP_UP:
        assert ACCESS[endpoint] in (PERSON, ANALYST, ADMIN), endpoint
        # Logged in, but longer ago than step-up lasts.
        settings_now = client.app.state.settings  # type: ignore[attr-defined]
        monkeypatch.setattr(settings_now, "step_up_minutes", 0)
        refused = admin.request(*endpoint.replace("{user_id}", "nothing").split(), json={})
        assert refused.status_code == 403, endpoint
        assert refused.json()["detail"]["needs"] == "step_up", endpoint
        assert send(with_token, endpoint) == 403, endpoint
        monkeypatch.setattr(settings_now, "step_up_minutes", 5)
        assert send(admin, endpoint) not in (401, 403), endpoint


def test_a_password_alone_is_not_enough(client: TestClient) -> None:
    browser = person(client, ADMIN, second_factor=False)
    assert browser.get("/api/auth/me").json()["second_factor"] is False
    for endpoint, access in ACCESS.items():
        if access in (VIEWER, ANALYST, ADMIN) and endpoint != ENDLESS:
            if endpoint.startswith(("GET /api/auth/", "POST /api/auth/")):
                continue
            response = browser.request(*_path(endpoint), json=None)
            assert response.status_code == 403, endpoint
            assert response.json()["detail"]["needs"] == "second_factor", endpoint
    secure(browser)
    assert browser.get("/api/agents").status_code == 200


def _path(endpoint: str) -> tuple[str, str]:
    method, path = endpoint.split()
    return method, path.replace("{", "").replace("}", "")


def test_api_tokens_act_with_their_scope(client: TestClient) -> None:
    admin = person(client, ADMIN)
    made = admin.post("/api/tokens", json={"name": "ci", "scope": "read"})
    assert made.status_code == 201, made.text
    secret = made.json()["secret"]
    assert secret.startswith("gha_")
    script = visitor(client)
    script.headers["Authorization"] = f"Bearer {secret}"
    assert script.get("/api/agents").status_code == 200
    assert script.post("/api/cases", json={"title": "x"}).status_code == 403
    assert script.get("/api/auth/passkeys").status_code == 403  # not a person
    listed = admin.get("/api/tokens").json()
    assert [token["name"] for token in listed] == ["ci"]
    assert "secret" not in listed[0] and listed[0]["last_used_at"]
    assert admin.delete(f"/api/tokens/{listed[0]['id']}").status_code == 204
    assert script.get("/api/agents").status_code == 401

    viewer = person(client, VIEWER)
    wanted = {"name": "more", "scope": "admin"}
    assert viewer.post("/api/tokens", json=wanted).status_code == 403
    expired = viewer.post("/api/tokens", json={"name": "x", "scope": "read", "expires_in_days": 0})
    assert expired.status_code == 422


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
