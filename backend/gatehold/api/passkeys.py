"""WebAuthn: logging in with a fingerprint, a face or a security key."""

import json
import threading
import time
from typing import Any, cast
from urllib.parse import urlsplit

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import (
    base64url_to_bytes,
    bytes_to_base64url,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from gatehold.config import is_address
from gatehold.store.accounts import Accounts, ConflictError
from gatehold.store.models import Passkey, User, now

CHALLENGE_SECONDS = 300
MAX_CHALLENGES = 10_000


class RejectedError(Exception):
    """Without the reason, which is of use only to an attacker."""


class _Challenges:
    """Each can be answered once, by the person it was made for."""

    def __init__(self) -> None:
        self._known: dict[bytes, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def add(self, challenge: bytes, purpose: str) -> None:
        with self._lock:
            while len(self._known) >= MAX_CHALLENGES:
                del self._known[next(iter(self._known))]  # the oldest
            self._known[challenge] = (purpose, time.monotonic() + CHALLENGE_SECONDS)

    def take(self, challenge: bytes, purpose: str) -> bool:
        with self._lock:
            wanted, expires = self._known.pop(challenge, ("", 0.0))
        return wanted == purpose and time.monotonic() < expires


class Passkeys:
    def __init__(self, accounts: Accounts, origin: str) -> None:
        self._accounts = accounts
        self._origin = origin
        self._host = urlsplit(origin).hostname or ""
        self._challenges = _Challenges()

    @property
    def possible(self) -> bool:
        """Browsers bind passkeys to a name, and do not accept a bare address."""
        return not is_address(self._host)

    def _check_possible(self) -> None:
        if not self.possible:
            raise ConflictError(
                "Passkeys need a host name. Set GATEHOLD_CONSOLE_URL to the console's address, "
                "such as http://localhost:7471."
            )

    def _take_challenge(self, credential: dict[str, Any], purpose: str) -> bytes:
        client_data = json.loads(base64url_to_bytes(credential["response"]["clientDataJSON"]))
        challenge = base64url_to_bytes(client_data["challenge"])
        if not self._challenges.take(challenge, purpose):
            raise RejectedError
        return challenge

    def registration_options(self, user: User) -> dict[str, Any]:
        self._check_possible()
        options = generate_registration_options(
            rp_id=self._host,
            rp_name="Gatehold",
            user_id=user.id.encode(),
            user_name=user.email,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            exclude_credentials=[
                PublicKeyCredentialDescriptor(id=base64url_to_bytes(passkey.id))
                for passkey in self._accounts.passkeys(user.id)
            ],
        )
        self._challenges.add(options.challenge, f"register {user.id}")
        return cast(dict[str, Any], json.loads(options_to_json(options)))

    def register(self, user: User, name: str, credential: dict[str, Any]) -> Passkey:
        self._check_possible()
        try:
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=self._take_challenge(credential, f"register {user.id}"),
                expected_rp_id=self._host,
                expected_origin=self._origin,
                require_user_verification=True,
            )
        except Exception:
            # The library raises many kinds of error for input that it does not expect.
            raise RejectedError from None
        passkey = Passkey(
            id=bytes_to_base64url(verified.credential_id),
            user_id=user.id,
            name=name,
            public_key=verified.credential_public_key,
            sign_count=verified.sign_count,
        )
        self._accounts.add_passkey(user, passkey)
        return passkey

    def login_options(self, user: User | None = None) -> dict[str, Any]:
        """The same for everyone, so that they do not give away who has an account. With ``user``,
        for proving again who one is: then only that person's passkeys answer."""
        self._check_possible()
        allowed = [
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(passkey.id))
            for passkey in (self._accounts.passkeys(user.id) if user else [])
        ]
        if user and not allowed:
            raise ConflictError("You have no passkey.")
        options = generate_authentication_options(
            rp_id=self._host,
            user_verification=UserVerificationRequirement.REQUIRED,
            allow_credentials=allowed or None,
        )
        self._challenges.add(options.challenge, f"step-up {user.id}" if user else "login")
        return cast(dict[str, Any], json.loads(options_to_json(options)))

    def log_in(self, credential: dict[str, Any], user: User | None = None) -> User:
        """With ``user``, proves that it is that person."""
        self._check_possible()
        try:
            challenge = self._take_challenge(credential, f"step-up {user.id}" if user else "login")
            found = self._accounts.find_passkey(
                bytes_to_base64url(base64url_to_bytes(credential["id"]))
            )
            if found is None or (user is not None and found[1].id != user.id):
                raise RejectedError
            passkey, owner = found
            handle = credential["response"].get("userHandle")
            if handle and base64url_to_bytes(handle) != owner.id.encode():
                raise RejectedError
            verified = verify_authentication_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=self._host,
                expected_origin=self._origin,
                credential_public_key=passkey.public_key,
                # Detects a copied security key. Synchronised passkeys always say zero.
                credential_current_sign_count=passkey.sign_count,
                require_user_verification=True,
            )
        except Exception:
            raise RejectedError from None
        self._accounts.used_passkey(passkey.id, verified.new_sign_count, now())
        return owner
