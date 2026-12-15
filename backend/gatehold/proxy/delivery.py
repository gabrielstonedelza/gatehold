"""Gets events from a ``gatehold wrap`` process to the server.

Every batch is written to the spool directory first and deleted once the server has it, so nothing
is lost when the server is down or this process is killed while sending. Spooled batches may
have been left by another process. Two processes sending the same one does no harm.
"""

import time
from pathlib import Path

import httpx2
import structlog

from gatehold.config import Settings
from gatehold.control import ENROLLMENT_HEADER
from gatehold.events import EventBatch

log = structlog.get_logger(__name__)

MAX_SPOOL_BYTES = 256_000_000
RETRY_SECONDS = 10.0


class Spool:
    def __init__(self, directory: Path) -> None:
        self._directory = directory
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)

    def add(self, batch: EventBatch) -> Path:
        """Raises ``OSError`` when the spool is full."""
        content = batch.model_dump_json().encode()
        if self._size() + len(content) > MAX_SPOOL_BYTES:
            raise OSError("the spool is full")
        path = self._directory / f"{time.time_ns()}-{batch.batch_id}.json"
        temporary = path.with_suffix(".tmp")
        temporary.touch(mode=0o600)
        temporary.write_bytes(content)
        return temporary.rename(path)

    def _size(self) -> int:
        total = 0
        for path in self._directory.iterdir():
            try:
                total += path.stat().st_size
            except FileNotFoundError:  # delivered by another process meanwhile
                continue
        return total

    def waiting(self) -> list[Path]:
        """Oldest first."""
        return sorted(self._directory.glob("*.json"))


class Delivery:
    """The recorder's sink in a wrapper process. Only ever used from the recorder's thread."""

    def __init__(self, settings: Settings) -> None:
        self._spool = Spool(settings.spool_dir)
        self._url = f"{settings.local_url}/api/ingest"
        self._client = httpx2.Client(
            verify=settings.ssl_context(),
            trust_env=False,
            timeout=httpx2.Timeout(5, connect=1),
            headers={
                "Authorization": f"Bearer {settings.load_ingest_token()}",
                "Content-Type": "application/json",
                **(
                    {ENROLLMENT_HEADER: settings.enrollment_token.get_secret_value()}
                    if settings.enrollment_token
                    else {}
                ),
            },
        )
        self._problem: str | None = None
        self._retry_at = 0.0

    def __call__(self, batch: EventBatch) -> None:
        if batch.sessions:
            self._spool.add(batch)
        if time.monotonic() >= self._retry_at:
            self._deliver()

    def _deliver(self) -> None:
        for path in self._spool.waiting():
            try:
                response = self._client.post(self._url, content=path.read_bytes())
            except FileNotFoundError:  # delivered by another process meanwhile
                continue
            except httpx2.HTTPError as error:
                self._failed(type(error).__name__)
                return
            if response.status_code in (400, 413, 422):
                log.error("batch_rejected", status=response.status_code, batch=path.name)
                # Set aside, so that it does not hold up the rest.
                path.rename(path.with_suffix(".rejected"))
            elif response.is_success:
                path.unlink(missing_ok=True)
            else:
                self._failed(f"HTTP {response.status_code}")
                return
        if self._problem:
            log.info("server_reachable_again")
            self._problem = None

    def _failed(self, problem: str) -> None:
        self._retry_at = time.monotonic() + RETRY_SECONDS
        if problem != self._problem:
            self._problem = problem
            log.warning(
                "server_unreachable",
                url=self._url,
                problem=problem,
                effect="tool calls continue, and events are saved to disk until it is back",
            )

    def close(self) -> None:
        self._client.close()
