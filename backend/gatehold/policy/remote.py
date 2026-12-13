"""Policies for a ``gatehold wrap`` process, which gets them from the server.

The last ones received are kept on disk, so that they stay in force while the server is down.
"""

import os
import threading
from pathlib import Path
from uuid import uuid4

import httpx2
import structlog

from gatehold.config import Settings
from gatehold.policy.guard import Snapshot

log = structlog.get_logger(__name__)

POLL_SECONDS = 3.0


class UnknownPoliciesError(Exception):
    pass


class RemotePolicies:
    def __init__(self, settings: Settings, server_id: str) -> None:
        self._server_id = server_id
        self._path: Path = settings.data_dir / "policies" / f"{server_id}.json"
        self._snapshot: Snapshot | None = None
        self._etag = ""
        self._problem: str | None = None
        self._client = httpx2.Client(
            verify=settings.ssl_context(),
            trust_env=False,
            timeout=httpx2.Timeout(3, connect=1),
            headers={"Authorization": f"Bearer {settings.load_ingest_token()}"},
        )
        self._url = f"{settings.local_url}/api/policies/snapshot"
        self._load()
        self._refresh()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="gatehold-policies", daemon=True)
        self._thread.start()

    def __call__(self, server_id: str) -> Snapshot:
        if self._snapshot is None:
            raise UnknownPoliciesError
        return self._snapshot

    def _load(self) -> None:
        try:
            self._snapshot = Snapshot.model_validate_json(self._path.read_bytes())
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as error:
            log.error("saved_policies_unreadable", path=str(self._path), error=type(error).__name__)

    def _save(self, content: bytes) -> None:
        temporary = self._path.with_name(f".{uuid4().hex}")
        try:
            self._path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as file:
                file.write(content)
            temporary.replace(self._path)
        except OSError as error:
            log.warning("policies_not_saved", error=type(error).__name__)

    def _run(self) -> None:
        while not self._stop.wait(POLL_SECONDS):
            self._refresh()

    def _refresh(self) -> None:
        try:
            response = self._client.get(
                self._url,
                params={"server_id": self._server_id},
                headers={"If-None-Match": self._etag},
            )
            if response.status_code != 304:
                response.raise_for_status()
                self._snapshot = Snapshot.model_validate_json(response.content)
                self._etag = response.headers.get("etag", "")
                self._save(response.content)
        except Exception as error:
            problem = type(error).__name__
            if problem != self._problem:
                self._problem = problem
                log.warning(
                    "policies_not_updated",
                    url=self._url,
                    problem=problem,
                    effect="the last known policies stay in force"
                    if self._snapshot
                    else "no policies are known",
                )
            return
        if self._problem:
            log.info("policies_updated_again")
            self._problem = None

    def close(self) -> None:
        self._stop.set()
        self._thread.join(5)
        self._client.close()
