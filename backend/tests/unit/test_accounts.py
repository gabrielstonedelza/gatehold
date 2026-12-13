from datetime import timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DatabaseError
from sqlmodel import Session as DbSession
from sqlmodel import select

from gatehold.api import accounts as api
from gatehold.api.auth import COOKIE
from gatehold.config import Settings
from gatehold.store import accounts
from gatehold.store.models import LoginSession, Role, User, now
from tests.unit.people import PASSWORD, Authenticator, person, visitor
from tests.unit.test_inventory import Agent, client, tool

__all__ = ["client"]  # a fixture

NEW = "another long password"


def log_in(browser: TestClient, email: str, password: str = PASSWORD) -> Any:
    return browser.post("/api/auth/login", json={"email": email, "password": password})


def change(browser: TestClient, old: str | None, new: str = NEW) -> Any:
    body = {"current_password": old, "new_password": new}
    return browser.post("/api/auth/password", json=body)


def is_in(browser: TestClient) -> bool:
    return browser.get("/api/auth/me").status_code == 200


def database(client: TestClient) -> Any:
    return client.app.state.store.database  # type: ignore[attr-defined]


def test_setting_up(client: TestClient, settings: Settings) -> None:
    browser = visitor(client)
    state = {"setup_needed": True, "passkeys_possible": True}
    assert browser.get("/api/auth/state").json() == state
    body = {"token": "wrong", "email": " Ama@Example.com ", "password": PASSWORD}
    assert browser.post("/api/auth/setup", json=body).status_code == 401
    body["token"] = settings.load_admin_token()
    for wrong in ({"password": "too short"}, {"email": "ama"}, {"email": "a <b@c.d>"}):
        assert browser.post("/api/auth/setup", json={**body, **wrong}).status_code == 422

    response = browser.post("/api/auth/setup", json=body)
    assert response.json()["email"] == "ama@example.com"
    assert response.json()["role"] == "admin"
    cookie = response.headers["set-cookie"]
    for wanted in ("HttpOnly", "SameSite=strict", "Path=/api;"):
        assert wanted in cookie
    assert "Secure" not in cookie
    assert is_in(browser)

    again = visitor(client)
    assert again.post("/api/auth/setup", json=body).status_code == 409
    assert again.get("/api/auth/state").json()["setup_needed"] is False


def test_passwords(client: TestClient) -> None:
    person(client, Role.VIEWER)
    browser = visitor(client)
    wrong = log_in(browser, "viewer@example.com", "wrong")
    unknown = log_in(browser, "nobody@example.com")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()
    assert log_in(browser, "Viewer@example.com").status_code == 200
    with DbSession(database(client)) as db:
        stored = db.exec(select(User)).one()
        sessions = db.exec(select(LoginSession.token_hash)).all()
    assert stored.password_hash and stored.password_hash.startswith("$argon2id$")
    assert browser.cookies[COOKIE] not in sessions


def test_guessing_is_slowed_down(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(accounts, "MAX_FAILURES", 3)
    person(client, Role.VIEWER)
    for email in ("viewer@example.com", "nobody@example.com"):
        results = [log_in(visitor(client), email, "wrong").status_code for _ in range(4)]
        assert results == [401, 401, 401, 429]
    assert log_in(visitor(client), "viewer@example.com").status_code == 429
    monkeypatch.setattr(accounts, "FAILURE_SECONDS", 0)
    assert log_in(visitor(client), "viewer@example.com").status_code == 200


def test_changing_the_password_ends_other_logins(client: TestClient) -> None:
    here = person(client, Role.VIEWER)
    elsewhere = visitor(client)
    log_in(elsewhere, "viewer@example.com")
    assert change(here, "wrong").status_code == change(here, None).status_code == 403
    assert change(here, PASSWORD, "short").status_code == 422
    assert change(here, PASSWORD).status_code == 204
    assert is_in(here) and not is_in(elsewhere)
    assert log_in(elsewhere, "viewer@example.com").status_code == 401
    assert log_in(elsewhere, "viewer@example.com", NEW).status_code == 200


def test_logging_out(client: TestClient) -> None:
    browser = person(client, Role.VIEWER)
    token = browser.cookies[COOKIE]
    assert browser.post("/api/auth/logout").status_code == 204
    assert COOKIE not in browser.cookies
    browser.cookies.set(COOKIE, token)
    assert not is_in(browser)


@pytest.mark.parametrize("limit", ["IDLE", "LONGEST"])
def test_logins_expire(client: TestClient, monkeypatch: pytest.MonkeyPatch, limit: str) -> None:
    browser = person(client, Role.VIEWER)
    assert is_in(browser)
    monkeypatch.setattr(accounts, limit, timedelta(0))
    assert not is_in(browser)


def test_changes_to_an_account_apply_at_once(client: TestClient) -> None:
    analyst = person(client, Role.ANALYST)
    user = client.get("/api/users").json()[0]
    url = f"/api/users/{user['id']}"
    assert analyst.post("/api/cases", json={"title": "x"}).status_code == 201
    assert client.patch(url, json={"role": "viewer"}).json()["role"] == "viewer"
    assert analyst.post("/api/cases", json={"title": "x"}).status_code == 403

    assert client.patch(url, json={"active": False}).json()["active"] is False
    assert not is_in(analyst)
    assert log_in(analyst, "analyst@example.com").status_code == 401
    assert client.post(f"{url}/invite").status_code == 409
    client.patch(url, json={"active": True})
    assert not is_in(analyst)  # has to log in again
    assert log_in(analyst, "analyst@example.com").status_code == 200


def test_someone_can_always_administer(client: TestClient) -> None:
    first = person(client, Role.ADMIN)
    url = f"/api/users/{first.get('/api/auth/me').json()['id']}"
    assert first.patch(url, json={"active": False}).status_code == 409
    assert first.patch(url, json={"role": "viewer"}).status_code == 409
    person(client, Role.ADMIN, "second@example.com")
    assert first.patch(url, json={"role": "viewer"}).status_code == 200


def test_invitations(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    new = {"email": "kofi@example.com", "role": "analyst"}
    invited = client.post("/api/users", json=new).json()
    assert client.post("/api/users", json=new).status_code == 409
    assert "hash" not in str(client.get("/api/users").json())
    code = {"code": invited["invite_code"], "password": PASSWORD}
    assert log_in(visitor(client), new["email"]).status_code == 401
    monkeypatch.setattr(accounts, "now", lambda: now() + timedelta(8))
    assert visitor(client).post("/api/auth/accept-invite", json=code).status_code == 401
    monkeypatch.undo()
    assert visitor(client).post("/api/auth/accept-invite", json=code).status_code == 200
    assert visitor(client).post("/api/auth/accept-invite", json=code).status_code == 401


def add_passkey(browser: TestClient, key: Authenticator) -> Any:
    options = browser.post("/api/auth/passkeys/options").json()
    body = {"name": "Laptop", "credential": key.create(options)}
    return browser.post("/api/auth/passkeys", json=body)


def use_passkey(browser: TestClient, key: Authenticator) -> Any:
    options = browser.post("/api/auth/passkey-login/options").json()
    return browser.post("/api/auth/passkey-login", json={"credential": key.get(options)})


def test_passkeys(client: TestClient) -> None:
    owner, key = person(client, Role.ANALYST), Authenticator()
    added = add_passkey(owner, key)
    assert added.status_code == 201, added.text
    assert add_passkey(owner, key).status_code == 409

    browser = visitor(client)
    entered = use_passkey(browser, key)
    assert entered.status_code == 200, entered.text
    assert entered.json()["role"] == "analyst"
    assert is_in(browser)
    (listed,) = owner.get("/api/auth/passkeys").json()
    assert listed["name"] == "Laptop" and listed["used_at"]

    other = person(client, Role.ADMIN)
    assert other.get("/api/auth/passkeys").json() == []
    assert other.delete(f"/api/auth/passkeys/{listed['id']}").status_code == 404
    assert owner.delete(f"/api/auth/passkeys/{listed['id']}").status_code == 204
    assert use_passkey(visitor(client), key).status_code == 401


def test_wrong_passkeys_are_refused(client: TestClient) -> None:
    owner = person(client, Role.ANALYST)
    for wrong in (
        Authenticator(origin="http://evil.example"),
        Authenticator(origin="http://localhost:1234"),
        Authenticator(host="evil.example"),
        Authenticator(verified=False),
    ):
        assert add_passkey(owner, wrong).status_code == 422

    key = Authenticator()
    add_passkey(owner, key)
    browser = visitor(client)
    assert use_passkey(browser, Authenticator()).status_code == 401

    # An answer can be used once.
    options = browser.post("/api/auth/passkey-login/options").json()
    answer = {"credential": key.get(options)}
    assert browser.post("/api/auth/passkey-login", json=answer).status_code == 200
    assert browser.post("/api/auth/passkey-login", json=answer).status_code == 401

    # A challenge for adding a passkey is not one for logging in.
    options = owner.post("/api/auth/passkeys/options").json()
    answer = {"credential": key.get(options)}
    assert browser.post("/api/auth/passkey-login", json=answer).status_code == 401

    # Nor is one for somebody else.
    other = person(client, Role.VIEWER)
    body = {"name": "x", "credential": Authenticator().create(options)}
    assert other.post("/api/auth/passkeys", json=body).status_code == 422

    # A copy of the key is behind the original.
    key.count = 0
    assert use_passkey(browser, key).status_code == 401
    key.count = 100
    assert use_passkey(browser, key).status_code == 200
    key.verified = False
    assert use_passkey(browser, key).status_code == 401

    for rubbish in ({}, {"id": 1}, {"response": {"clientDataJSON": "e30"}}, {"response": 3}):
        result = browser.post("/api/auth/passkey-login", json={"credential": rubbish})
        assert result.status_code == 401


def test_a_new_invitation_starts_the_account_afresh(client: TestClient) -> None:
    owner, key = person(client, Role.ANALYST), Authenticator()
    add_passkey(owner, key)
    user = client.get("/api/users").json()[0]
    code = client.post(f"/api/users/{user['id']}/invite").json()["invite_code"]
    assert is_in(owner)  # until it is accepted
    body = {"code": code, "password": NEW}
    assert visitor(client).post("/api/auth/accept-invite", json=body).status_code == 200
    assert not is_in(owner)
    assert use_passkey(visitor(client), key).status_code == 401
    assert log_in(visitor(client), user["email"]).status_code == 401


def test_adding_a_passkey_needs_a_recent_login(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    browser = person(client, Role.VIEWER)
    monkeypatch.setattr(api, "RECENT", timedelta(0))
    refused = browser.post("/api/auth/passkeys/options")
    assert refused.status_code == 403 and "Log in again" in refused.text


def test_passkeys_need_a_host_name(settings: Settings) -> None:
    from gatehold.api.app import create_app

    changed = Settings(
        data_dir=settings.data_dir,
        allowed_hosts=["testserver"],
        console_url="http://127.0.0.1:7471",
    )
    with TestClient(create_app(changed)) as client:
        assert client.get("/api/auth/state").json()["passkeys_possible"] is False
        response = client.post("/api/auth/passkey-login/options", headers={"X-Gatehold": "1"})
        assert response.status_code == 409 and "GATEHOLD_CONSOLE_URL" in response.text


@pytest.mark.parametrize(
    ("url", "origin"),
    [
        ("https://gatehold.example.com", "https://gatehold.example.com"),
        ("https://gatehold.example.com:443/x", "https://gatehold.example.com"),
        ("https://gatehold.example.com:8443/", "https://gatehold.example.com:8443"),
        ("http://[::1]:7471", "http://[::1]:7471"),
    ],
)
def test_console_origin(url: str, origin: str) -> None:
    assert Settings(console_url=url).console_origin == origin


# --- Audit log


def test_changes_are_in_the_audit_log(client: TestClient) -> None:
    admin = person(client, Role.ADMIN)
    Agent(client).list_tools(tool())
    admin.patch("/api/servers/s", json={"status": "blocked"})
    policy = "{name: p, action: alert, scope: {tools: x}}"
    client.put("/api/policies/p", content=policy)
    client.delete("/api/policies/p")
    log_in(visitor(client), "admin@example.com", "wrong secret password")

    entries = client.get("/api/audit").json()
    assert [(e["actor"], e["action"]) for e in reversed(entries)] == [
        ("admin-token", "user.create"),
        ("admin@example.com", "user.accept_invite"),
        ("admin@example.com", "user.login"),
        ("admin@example.com", "server.set_status"),
        ("admin-token", "policy.set"),
        ("admin-token", "policy.delete"),
    ]
    assert entries[2]["target"] == "server:s" and entries[2]["detail"]["status"] == "blocked"
    assert entries[1]["detail"]["policy"]["action"] == "alert"
    everything = str(entries)
    assert PASSWORD not in everything and "wrong secret" not in everything
    assert len(client.get("/api/audit", params={"actor": "admin-token"}).json()) == 3
    assert len(client.get("/api/audit", params={"before": entries[0]["id"]}).json()) == 5

    verified = client.get("/api/audit/verify").json()
    assert verified == {
        "ok": True,
        "entries": 6,
        "broken_at": None,
        "last_hash": entries[0]["hash"],
    }


@pytest.mark.parametrize(
    ("change", "broken_at"),
    [
        ("UPDATE auditlog SET actor = 'someone' WHERE id = 2", 2),
        ("UPDATE auditlog SET detail = '{}' WHERE id = 2", 2),
        ("UPDATE auditlog SET ts = '2026-01-01 00:00:00' WHERE id = 2", 2),
        ("DELETE FROM auditlog WHERE id = 2", 3),
        ("DELETE FROM auditlog WHERE id = 1", 2),
        ("UPDATE auditlog SET id = 9 WHERE id = 3", 9),
    ],
)
def test_tampering_is_noticed(client: TestClient, change: str, broken_at: int) -> None:
    for name in ("a", "b", "c"):
        client.post("/api/users", json={"email": f"{name}@example.com", "role": "viewer"})
    with database(client).connect() as db, pytest.raises(DatabaseError, match="cannot be changed"):
        db.execute(text(change))
    with database(client).begin() as db:
        for trigger in ("auditlog_no_update", "auditlog_no_delete"):
            db.execute(text(f"DROP TRIGGER {trigger}"))
        db.execute(text(change))
    result = client.get("/api/audit/verify").json()
    assert (result["ok"], result["broken_at"]) == (False, broken_at)


def test_refused_changes_are_not_in_the_audit_log(client: TestClient) -> None:
    person(client, Role.ADMIN)
    before = len(client.get("/api/audit").json())
    user = client.get("/api/users").json()[0]
    assert client.patch(f"/api/users/{user['id']}", json={"active": False}).status_code == 409
    assert client.patch("/api/servers/none", json={"status": "blocked"}).status_code == 404
    assert len(client.get("/api/audit").json()) == before
