"""What a server is, as far as can be told on this computer (addendum 01, A6).

Gatehold asks no package registry: it makes no requests of its own. So a pin can hold

- ``version``: a package and version written in the command, such as ``pkg@1.2.3`` for npx or
  ``pkg==1.2.3`` for uvx and pipx;
- ``binary_hash``: the SHA-256 of the program that runs, or of the script that a launcher such as
  ``python`` or ``node`` runs;
- ``tls_fingerprint``: the SHA-256 of a remote server's certificate.
"""

import fnmatch
import hashlib
import re
import socket
import ssl
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel

from gatehold.control import PinType

LAUNCHERS = {
    "bun", "bunx", "deno", "docker", "node", "npm", "npx", "pipx", "pnpm", "pnpx", "podman",
    "python", "python3", "uv", "uvx", "yarn",
}  # fmt: skip
"""Programs that run something else, which is what a pin is about."""
LARGEST_HASHED = 512 * 1024 * 1024
_NPM = re.compile(r"^((?:@[\w.-]+/)?[\w.-]+)@(\d[\w.+-]*)$")
_PIP = re.compile(r"^([A-Za-z0-9][\w.-]*)(?:\[[\w,.-]+\])?==([\w.+!-]+)$")


class Observed(BaseModel):
    pin_type: PinType
    value: str


def _launcher(path: str) -> bool:
    name = Path(path).name.lower().removesuffix(".exe")
    return name in LAUNCHERS or re.fullmatch(r"python3?(\.\d+)?|node\d*", name) is not None


def file_hash(path: Path) -> str | None:
    try:
        if not path.is_file() or path.stat().st_size > LARGEST_HASHED:
            return None
        digest = hashlib.sha256()
        with path.open("rb") as file:
            for block in iter(lambda: file.read(1 << 20), b""):
                digest.update(block)
        return digest.hexdigest()
    except OSError:
        return None


def observe_command(command: Sequence[str], executable: str) -> list[Observed]:
    """What can be pinned about a server that runs this command."""
    found: list[Observed] = []
    for argument in command[1:]:
        if argument.startswith("-"):
            continue
        if match := _NPM.match(argument) or _PIP.match(argument):
            name, version = match[1], match[2]
            found.append(Observed(pin_type=PinType.VERSION, value=f"{name.lower()}@{version}"))
            break
    program: str | None = executable
    if _launcher(executable):
        scripts = (a for a in command[1:] if not a.startswith("-") and Path(a).is_file())
        program = next(scripts, None)
    if program and (digest := file_hash(Path(program))):
        found.append(Observed(pin_type=PinType.BINARY_HASH, value=digest))
    return found


def certificate_fingerprint(url: str, context: ssl.SSLContext | None, timeout: float = 3) -> str:
    """The SHA-256 of the certificate that an HTTPS server presents. Raises if it cannot be
    reached. Only the server itself is asked."""
    parts = urlsplit(url)
    host, port = parts.hostname or "", parts.port or 443
    context = context or ssl.create_default_context()
    with (
        socket.create_connection((host, port), timeout=timeout) as raw,
        context.wrap_socket(raw, server_hostname=host) as tls,
    ):
        der = tls.getpeercert(binary_form=True)
    if not der:
        raise ssl.SSLError("no certificate")
    return hashlib.sha256(der).hexdigest()


def package(value: str) -> str:
    """The package of a ``version`` pin's value."""
    return value.rsplit("@", 1)[0]


def problems(
    pins: Sequence[tuple[PinType, str, dict[str, Any]]], observed: Sequence[Observed], target: str
) -> list[str]:
    """How the server differs from its pins: (type, value, allowed sources) each."""
    seen = {item.pin_type: item.value for item in observed}
    found: list[str] = []
    for pin_type, value, allowed in pins:
        now = seen.get(pin_type)
        if pin_type is PinType.VERSION:
            if now is None:
                found.append(f"The command no longer names a version; the pin is {value}.")
            elif now != value:
                found.append(f"The command runs {now}; the pin is {value}.")
        elif pin_type is PinType.BINARY_HASH:
            if now is None:
                found.append("The program could not be read to compare it with its pin.")
            elif now != value:
                found.append("The program is not the one that was pinned: its SHA-256 differs.")
        elif pin_type is PinType.TLS_FINGERPRINT and now is not None and now != value:
            found.append("The server presents a different certificate than the pinned one.")
        found += _sources(allowed, now if pin_type is PinType.VERSION else None, target)
    return list(dict.fromkeys(found))


def _sources(allowed: dict[str, Any], version: str | None, target: str) -> list[str]:
    found = []
    packages = [str(p) for p in allowed.get("packages") or []]
    if packages and version and not any(fnmatch.fnmatch(package(version), p) for p in packages):
        found.append(f"The package {package(version)} is not among the allowed sources.")
    hosts = [str(h) for h in allowed.get("hosts") or []]
    host = urlsplit(target).hostname if "://" in target else None
    if hosts and host and not any(fnmatch.fnmatch(host, h) for h in hosts):
        found.append(f"The host {host} is not among the allowed sources.")
    return found
