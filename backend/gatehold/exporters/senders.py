"""Delivers items. Either everything that was given arrives, or ``DeliveryError`` is raised."""

import asyncio
import contextlib
import hashlib
import hmac
import os
import ssl
import time
from pathlib import Path
from typing import Any

import httpx2
from anyio import to_thread

from gatehold import __version__
from gatehold.exporters import formats
from gatehold.exporters.formats import Item
from gatehold.exporters.model import CefConfig, HecConfig, JsonlConfig, WebhookConfig
from gatehold.local import is_here

SECONDS = 15
MAX_FILE_BYTES = 100_000_000
KEPT_FILES = 5

_HEC_PROBLEMS = {
    1: "The token is disabled.",
    3: "The token is missing or malformed.",
    4: "The token is not valid.",
    7: "The token may not write to this index, or there is no such index.",
    9: "Splunk is busy.",
    10: "The token wants acknowledgements. Switch off indexer acknowledgement for it.",
    14: "The event collector is switched off. Enable it in its global settings.",
}


class DeliveryError(Exception):
    """Says what went wrong in words that are safe to show and log: without addresses, which can
    contain credentials, and without anything that the receiver made up."""


class TooLargeError(DeliveryError):
    def __init__(self) -> None:
        super().__init__("The receiver says that this is too large.")


def _tls(config: WebhookConfig | HecConfig | CefConfig) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if config.ca_certificates:
        context.load_verify_locations(cadata=config.ca_certificates)
    if config.insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _problem(error: BaseException | None) -> DeliveryError:
    seen: BaseException | None = error
    while seen is not None:
        if isinstance(seen, ssl.SSLCertVerificationError):
            return DeliveryError("The receiver's certificate is not trusted.")
        if isinstance(seen, ssl.SSLError):
            return DeliveryError("No secure connection could be made.")
        if isinstance(seen, TimeoutError | httpx2.TimeoutException):
            return DeliveryError(f"There was no answer within {SECONDS} seconds.")
        seen = seen.__cause__ or seen.__context__
    return DeliveryError("The receiver could not be reached.")


async def _post(
    config: WebhookConfig | HecConfig, url: str, body: bytes, headers: dict[str, str]
) -> httpx2.Response:
    headers = {
        "Content-Type": "application/json",
        "User-Agent": f"Gatehold/{__version__}",
        **headers,
    }
    try:
        async with (
            asyncio.timeout(SECONDS),
            httpx2.AsyncClient(
                verify=_tls(config),
                timeout=SECONDS,
                follow_redirects=False,
                # A proxy would take what is meant for this computer to another one.
                trust_env=not is_here(config.computer),
            ) as client,
        ):
            return await client.post(url, content=body, headers=headers)
    except (httpx2.HTTPError, OSError) as error:
        raise _problem(error) from None


def _check(response: httpx2.Response) -> None:
    if response.status_code == 413:
        raise TooLargeError
    if response.is_redirect:
        raise DeliveryError(
            f"The receiver answered {response.status_code}, to go to another address. "
            "Give that address instead."
        )
    if not response.is_success:
        raise DeliveryError(f"The receiver answered {response.status_code}.")


def signature(secret: str, timestamp: int, body: bytes) -> str:
    signed = hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256)
    return f"t={timestamp},v1={signed.hexdigest()}"


async def _webhook(config: WebhookConfig, items: list[Item]) -> None:
    body = formats.webhook(items)
    headers = {}
    if config.authorization:
        headers["Authorization"] = config.authorization
    if config.signing_secret:
        headers["X-Gatehold-Signature"] = signature(config.signing_secret, int(time.time()), body)
    _check(await _post(config, str(config.url), body, headers))


async def _hec(config: HecConfig, items: list[Item]) -> None:
    url = str(config.url).rstrip("/")
    if config.url.path in (None, "", "/"):
        url += "/services/collector/event"
    headers = {"Authorization": f"Splunk {config.token}"}
    response = await _post(config, url, formats.hec(items, config.index), headers)
    code: Any = None
    with contextlib.suppress(ValueError, AttributeError):
        code = response.json().get("code")
    if isinstance(code, int) and code in _HEC_PROBLEMS:
        raise DeliveryError(_HEC_PROBLEMS[code])
    _check(response)
    if code != 0:
        raise DeliveryError("There is something at this address, but not a Splunk event collector.")


async def _cef(config: CefConfig, items: list[Item]) -> None:
    lines = [formats.syslog(item).encode() for item in items]
    try:
        async with asyncio.timeout(SECONDS):
            if config.protocol == "udp":
                loop = asyncio.get_running_loop()
                transport, _ = await loop.create_datagram_endpoint(
                    asyncio.DatagramProtocol, remote_addr=(config.host, config.port)
                )
                for line in lines:
                    transport.sendto(line)
                transport.close()
                return
            _, writer = await asyncio.open_connection(
                config.host, config.port, ssl=_tls(config) if config.protocol == "tls" else None
            )
            try:
                writer.writelines(line + b"\n" for line in lines)
                await writer.drain()
            finally:
                writer.close()
            await writer.wait_closed()
    except OSError as error:  # includes timeouts and TLS
        raise _problem(error) from None


def _rotate(path: Path) -> None:
    """``x.jsonl`` becomes ``x.jsonl.1``, and so on."""
    for number in range(KEPT_FILES - 1, 0, -1):
        older = path.with_name(f"{path.name}.{number}")
        if older.exists():
            older.replace(path.with_name(f"{path.name}.{number + 1}"))
    path.replace(path.with_name(f"{path.name}.1"))


def _append(directory: Path, name: str, items: list[Item]) -> None:
    path = directory / name
    content = "".join(formats.to_json(item) + "\n" for item in items).encode()
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.exists() and path.stat().st_size + len(content) > MAX_FILE_BYTES:
            _rotate(path)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW
        descriptor = os.open(path, flags, 0o600)
        with os.fdopen(descriptor, "ab", buffering=0) as file:
            before = os.fstat(descriptor).st_size
            try:
                rest = memoryview(content)
                while rest:
                    rest = rest[file.write(rest) :]
                os.fsync(descriptor)
            except OSError:
                # Half a line would make the next one unreadable as well.
                os.ftruncate(descriptor, before)
                raise
    except OSError as error:
        raise DeliveryError(f"The file cannot be written: {error.strerror}.") from None


async def send(
    config: WebhookConfig | HecConfig | CefConfig | JsonlConfig,
    items: list[Item],
    directory: Path,
) -> None:
    """``directory`` is where files go."""
    if isinstance(config, WebhookConfig):
        await _webhook(config, items)
    elif isinstance(config, HecConfig):
        await _hec(config, items)
    elif isinstance(config, CefConfig):
        await _cef(config, items)
    else:
        await to_thread.run_sync(_append, directory, config.file, items)
