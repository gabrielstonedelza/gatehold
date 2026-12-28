from fastapi.testclient import TestClient
from sqlmodel import Session as DbSession
from sqlmodel import select

from gatehold.look import Look
from gatehold.store.models import Role, User
from tests.unit.people import person
from tests.unit.test_inventory import client

__all__ = ["client"]  # a fixture

BUILT_IN = {"theme": "ultraviolet", "shade": "dark", "effects": "full"}
LIGHT = {"theme": "icegrid", "shade": "light", "effects": "reduced"}
VENOM = {"theme": "venom", "shade": "system", "effects": "off"}


def test_everyone_has_their_own_look(client: TestClient) -> None:
    admin, viewer = person(client, Role.ADMIN), person(client, Role.VIEWER)
    assert viewer.get("/api/look").json() == {"mine": None, "default": BUILT_IN}

    assert viewer.put("/api/look", json=LIGHT).json() == {"mine": LIGHT, "default": BUILT_IN}
    assert admin.get("/api/look").json()["mine"] is None

    assert viewer.put("/api/look/default", json=VENOM).status_code == 403
    assert admin.put("/api/look/default", json=VENOM).json() == {"mine": None, "default": VENOM}
    assert viewer.get("/api/look").json() == {"mine": LIGHT, "default": VENOM}
    assert viewer.delete("/api/look").json() == {"mine": None, "default": VENOM}
    assert "option:look" in admin.get("/api/audit").text


def test_only_known_looks_are_kept(client: TestClient) -> None:
    viewer = person(client, Role.VIEWER)
    for wrong in (
        LIGHT | {"theme": "neon"},
        LIGHT | {"shade": "<script>"},
        LIGHT | {"effects": 1},
    ):
        assert viewer.put("/api/look", json=wrong).status_code == 422, wrong
    assert viewer.get("/api/look").json()["mine"] is None


def test_a_stored_look_of_another_version_is_ignored(client: TestClient) -> None:
    viewer = person(client, Role.VIEWER)
    viewer.put("/api/look", json=LIGHT)
    store = client.app.state.store  # type: ignore[attr-defined]
    for text in ("", "null", "[]", "{", '{"theme": "neon", "shade": "dark", "effects": "full"}'):
        with DbSession(store.database) as db:
            for user in db.exec(select(User)):
                user.look = text
                db.add(user)
            db.commit()
        assert viewer.get("/api/look").json()["mine"] is None, text
    assert Look.loads(Look().dumps()) == Look()
