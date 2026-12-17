"""Logged-in people, and an authenticator in software."""

import hashlib
import json
from typing import Any, Protocol

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from webauthn.helpers import bytes_to_base64url

from gatehold import totp
from gatehold.store.models import Role

ORIGIN = "http://localhost:7471"
PASSWORD = "correct horse battery"  # noqa: S105 (only for these tests)


def visitor(client: TestClient) -> TestClient:
    """Another browser, in which nobody is logged in. Shares the running server."""
    other = TestClient(client.app)
    other.headers["X-Gatehold"] = "1"
    return other


class Browser(Protocol):
    def post(self, url: str, *, json: Any = None) -> Any: ...


_used: dict[str, int] = {}
"""The last step of each authenticator: each code works once."""


def next_code(secret: str) -> str:
    """A code that the server has not seen yet. Up to three in 30 seconds, as it accepts the steps
    either side of now."""
    step = max(_used.get(secret, 0) + 1, totp.now_step() - totp.DRIFT)
    assert step <= totp.now_step() + totp.DRIFT, "too many codes at once"
    _used[secret] = step
    return totp.code(secret, step)


def secure(browser: Browser, api: str = "/api", email: str = "") -> str:
    """Sets up an authenticator app for whoever is logged in. Returns its secret."""
    started = browser.post(f"{api}/auth/totp")
    assert started.status_code == 200, started.text
    secret: str = started.json()["secret"]
    confirmed = browser.post(f"{api}/auth/totp/confirm", json={"code": next_code(secret)})
    assert confirmed.status_code == 200, confirmed.text
    if email:
        SECRETS[email] = secret
    return secret


SECRETS: dict[str, str] = {}
"""Authenticator secrets of the people made here, by email address."""


def set_up(client: TestClient) -> None:
    """Gatehold counts as set up once there is an account: before, only the token gets in."""
    client.post("/api/users", json={"email": "first@example.com", "role": "viewer"})


def person(
    client: TestClient, role: Role, email: str = "", *, second_factor: bool = True
) -> TestClient:
    """Someone with this role, logged in, with an authenticator app unless told otherwise.
    ``client`` needs the administrator token."""
    email = email or f"{role.value}@example.com"
    invited = client.post("/api/users", json={"email": email, "role": role.value})
    assert invited.status_code == 201, invited.text
    browser = visitor(client)
    accepted = browser.post(
        "/api/auth/accept-invite",
        json={"code": invited.json()["invite_code"], "password": PASSWORD},
    )
    assert accepted.status_code == 200, accepted.text
    if second_factor:
        secure(browser, email=email)
    return browser


class Authenticator:
    """Holds one passkey."""

    def __init__(
        self, origin: str = ORIGIN, host: str = "localhost", verified: bool = True
    ) -> None:
        self.origin, self.host, self.verified = origin, host, verified
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.id = hashlib.sha256(str(id(self)).encode()).digest()
        self.count = 0
        self.user_handle = ""

    def _client_data(self, kind: str, challenge: str) -> bytes:
        return json.dumps({"type": kind, "challenge": challenge, "origin": self.origin}).encode()

    def _data(self, attested: bytes = b"") -> bytes:
        self.count += 1
        flags = 0x01 | (0x04 if self.verified else 0) | (0x40 if attested else 0)
        host = hashlib.sha256(self.host.encode()).digest()
        return host + bytes([flags]) + self.count.to_bytes(4, "big") + attested

    def _credential(self, response: dict[str, str]) -> dict[str, Any]:
        own = bytes_to_base64url(self.id)
        return {"id": own, "rawId": own, "type": "public-key", "response": response}

    def create(self, options: dict[str, Any]) -> dict[str, Any]:
        self.user_handle = options["user"]["id"]
        point = self.key.public_key().public_numbers()
        x, y = point.x.to_bytes(32, "big"), point.y.to_bytes(32, "big")
        public = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: x, -3: y})
        attested = bytes(16) + len(self.id).to_bytes(2, "big") + self.id + public
        attestation = {"fmt": "none", "attStmt": {}, "authData": self._data(attested)}
        return self._credential(
            {
                "clientDataJSON": bytes_to_base64url(
                    self._client_data("webauthn.create", options["challenge"])
                ),
                "attestationObject": bytes_to_base64url(cbor2.dumps(attestation)),
            }
        )

    def get(self, options: dict[str, Any]) -> dict[str, Any]:
        client_data = self._client_data("webauthn.get", options["challenge"])
        data = self._data()
        signature = self.key.sign(
            data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
        )
        return self._credential(
            {
                "clientDataJSON": bytes_to_base64url(client_data),
                "authenticatorData": bytes_to_base64url(data),
                "signature": bytes_to_base64url(signature),
                "userHandle": self.user_handle,
            }
        )
