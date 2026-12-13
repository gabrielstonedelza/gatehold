"""Encrypts credentials that Gatehold has to use itself, and so cannot store as a hash.

The key is never kept next to the data. It comes from ``GATEHOLD_ENCRYPTION_KEY``, or otherwise from
the keyring of the operating system, where it is created when it is first needed. Without either of
them, credentials cannot be stored at all.
"""

import os
import secrets
import threading

import structlog
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from gatehold.config import Settings

log = structlog.get_logger(__name__)

SERVICE = "gatehold"
_NONCE = 12


class NoKeyError(Exception):
    """There is nowhere to keep the key."""

    def __init__(self) -> None:
        super().__init__(
            "Credentials cannot be encrypted, because this computer has no keyring that Gatehold "
            "can use. Set GATEHOLD_ENCRYPTION_KEY to a long random value, for example from "
            "`openssl rand -base64 32`, and restart Gatehold."
        )


class WrongKeyError(Exception):
    def __init__(self) -> None:
        super().__init__(
            "The stored credentials were encrypted with another key. Enter them again, or bring "
            "the old key back."
        )


class Vault:
    def __init__(self, settings: Settings) -> None:
        self._configured = settings.encryption_key
        self._account = str(settings.data_dir)
        self._cipher: AESGCM | None = None
        self._lock = threading.Lock()

    def _secret(self, *, create: bool) -> str | None:
        if self._configured is not None:
            return self._configured.get_secret_value()
        import keyring
        from keyring.errors import KeyringError

        try:
            secret = keyring.get_password(SERVICE, self._account)
            if secret is None and create:
                keyring.set_password(SERVICE, self._account, secrets.token_urlsafe(32))
                # Read back: some keyrings accept anything, and keep nothing.
                secret = keyring.get_password(SERVICE, self._account)
        except (KeyringError, OSError, RuntimeError) as error:
            log.warning("keyring_unavailable", error=type(error).__name__)
            return None
        return secret

    def _get(self, *, create: bool) -> AESGCM | None:
        # The keyring may ask the person in front of the computer, so only when it is needed.
        with self._lock:
            if self._cipher is None and (secret := self._secret(create=create)):
                key = HKDF(SHA256(), 32, salt=None, info=b"gatehold credentials").derive(
                    secret.encode()
                )
                self._cipher = AESGCM(key)
            return self._cipher

    def encrypt(self, text: str, purpose: str) -> bytes:
        """``purpose`` says what the text belongs to. It can only be decrypted for the same one, so
        that swapping rows in the database does not send a credential somewhere else."""
        cipher = self._get(create=True)
        if cipher is None:
            raise NoKeyError
        nonce = os.urandom(_NONCE)
        return nonce + cipher.encrypt(nonce, text.encode(), purpose.encode())

    def decrypt(self, data: bytes, purpose: str) -> str:
        cipher = self._get(create=False)
        if cipher is None:
            raise WrongKeyError
        try:
            return cipher.decrypt(data[:_NONCE], data[_NONCE:], purpose.encode()).decode()
        except (InvalidTag, ValueError):
            raise WrongKeyError from None
