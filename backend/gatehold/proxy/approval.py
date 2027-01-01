"""Holding a call until a person decides about it (addendum 01, A3).

The guard says that a call has to wait. A proxy then asks for a request, waits for its state, and
passes the call on or answers the agent itself:

- approved: the call goes on to the server;
- denied, or nobody decided in time: the agent gets an error;
- the agent stopped waiting, or the proxy may not hold it longer: the agent is told to try again
  once the call was approved. The same call then goes through once, within ten minutes.

An approval lets one call out: whoever passes a call on uses it up first.

``gatehold wrap`` asks the server over HTTP; the HTTP proxy, which runs in the server, asks the
store directly.
"""

import hashlib
import hmac
import json
import threading
import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from itertools import islice
from pathlib import PurePath
from typing import Any, Protocol

import anyio
import httpx2
from anyio import to_thread

from gatehold.config import Settings
from gatehold.control import RequestState
from gatehold.events import Asked, Ruling
from gatehold.policy.files import unseen_files
from gatehold.policy.guard import Check, refuse
from gatehold.proxy.conversation import Conversation
from gatehold.proxy.redact import Redactor

MAX_ARGUMENTS = 16_000
"""Characters of the redacted arguments that a person sees."""
MAX_SHOWN = (4000, 1000, 200)
"""Of a single value, if all of them together are too long. The first of these that fits is used."""
STEP = 0.1
"""How often the HTTP proxy, in the server, looks at the state of a request."""
WAIT = 25.0
"""How long ``gatehold wrap`` asks the server to wait for a decision at a time."""


class Waiter(Protocol):
    def ask(self, asked: Asked) -> tuple[str, RequestState, float]:
        """The request's id, state, and the seconds left until it expires."""
        ...

    def wait(self, request_id: str, seconds: float) -> RequestState | None:
        """Its state once it is decided, or after this many seconds."""
        ...

    def take(self, request_id: str) -> bool:
        """Use up the approval. False if another call did."""
        ...


def _shorten(value: Any, longest: int) -> tuple[Any, int]:
    """The value with the middle of long texts left out, and how many characters that were. The
    end stays, because that is where somebody would hide something."""
    if isinstance(value, str) and len(value) > longest:
        out = len(value) - longest
        half = longest // 2
        return f"{value[:half]} […{out} characters left out…] {value[-half:]}", out
    if isinstance(value, list):
        items = [_shorten(item, longest) for item in value]
        return [item for item, _ in items], sum(out for _, out in items)
    if isinstance(value, dict):
        fields = {key: _shorten(item, longest) for key, item in value.items()}
        return {key: item for key, (item, _) in fields.items()}, sum(
            out for _, out in fields.values()
        )
    return value, 0


def shown(arguments: Any) -> tuple[str, int]:
    """Redacted arguments as JSON for a person, and how many characters of them are missing."""
    text = whole = json.dumps(arguments, ensure_ascii=False)
    left_out = 0
    for longest in MAX_SHOWN:
        if len(text) <= MAX_ARGUMENTS:
            return text, left_out
        shorter, left_out = _shorten(arguments, longest)
        text = json.dumps(shorter, ensure_ascii=False)
    if len(text) <= MAX_ARGUMENTS:
        return text, left_out
    half = MAX_ARGUMENTS // 2
    left_out = len(whole) - 2 * half
    return f"{text[:half]} […{left_out} characters left out…] {text[-half:]}", left_out


def asked_for(
    conversation: Conversation,
    ruling: Ruling,
    tool: str,
    arguments: Any,
    key: bytes,
    files: dict[str, str] | None = None,
) -> Asked:
    """What a person needs to know about a call that waits. Secrets are redacted. ``files`` are
    those that the call names: with another content it is another call."""
    assert ruling.approval is not None  # noqa: S101 (the guard set it)
    redactor = Redactor()
    safe = redactor.value(arguments)
    analysis = conversation.analyzer.request("", tool, safe, redactor)
    tags = sorted({*redactor.tags, *analysis.tags})
    text, left_out = shown(safe)
    what = [arguments, files] if files else arguments
    canonical = json.dumps(what, sort_keys=True, ensure_ascii=False).encode("utf-8", "replace")
    reason = ruling.approval.reason
    if ruling.approval.bound:
        reason += not_shown(arguments, files or {})
    return Asked(
        session=conversation.info,
        tool=tool,
        args_redacted=text,
        # Keyed, so that a short secret in the arguments cannot be found by trying.
        args_digest=hmac.new(key, canonical, hashlib.sha256).hexdigest(),
        reason=reason[:1000],
        risk_summary=", ".join(tags),
        rule_id=ruling.approval.rule_id,
        policy=ruling.approval.policy,
        timeout_s=ruling.approval.timeout_s,
        left_out=left_out,
        bound=ruling.approval.bound,
        sends_to=ruling.approval.sends_to,
        earlier=ruling.approval.earlier,
    )


def not_shown(arguments: Any, files: dict[str, str]) -> str:
    """What the person cannot see here."""

    def names(paths: Iterable[str]) -> str:
        every = dict.fromkeys(PurePath(path).name for path in paths)
        return Redactor().text(", ".join(every))[:200]

    text = ""
    if files:
        text = (
            f" The content of {names(files)} is not shown here. If it changes, you are asked again."
        )
    if unseen := names(islice(unseen_files(arguments, files), 20)):
        text += f" The content of {unseen} is not shown here, and can change."
    return text


@dataclass(frozen=True)
class Outcome:
    request_id: str
    state: RequestState
    """``PENDING`` if the proxy stopped waiting before anyone decided."""
    timeout_s: float = 0


def settle(raw: bytes, check: Check, outcome: Outcome, stopped: str | None = None) -> Check:
    """What happens to the held call: it goes on, or the agent gets an error."""
    ruling = check.held
    assert ruling is not None  # noqa: S101 (only held calls are settled)
    decided = replace(ruling, approval=None, approval_request_id=outcome.request_id)
    if outcome.state is RequestState.APPROVED and stopped is None:
        tags = (*ruling.tags, "approval:approved")
        return Check(
            tuple(replace(decided, tags=tags) if r is ruling else r for r in check.rulings)
        )
    if stopped:
        message = stopped
    elif outcome.state is RequestState.DENIED:
        message = "Gatehold blocked this call: a person denied it."
    elif outcome.state is RequestState.EXPIRED:
        message = "Gatehold blocked this call: nobody approved it in time."
    else:
        message = (
            f"Waiting for approval (ref APR-{outcome.request_id}); retry after approval. "
            "Gatehold holds this call until a person decides."
        )
    tags = (*ruling.tags, f"approval:{outcome.state.value}")
    return refuse(raw, replace(decided, message=message, tags=tags))


def hold(
    waiter: Waiter,
    asked: Asked,
    *,
    longest: float | None,
    cancelled: threading.Event,
    waits: Callable[[str], None] = lambda _request_id: None,
) -> Outcome:
    """Wait for a decision, in a thread of its own. ``cancelled`` ends the wait early. ``waits`` is
    called with the request once somebody has to decide."""
    until = None if longest is None else time.monotonic() + longest
    while True:
        request_id, state, left = waiter.ask(asked)
        waited = state is RequestState.PENDING
        if waited:
            waits(request_id)
        deadline = time.monotonic() + left
        deadline = deadline if until is None else min(deadline, until)
        while state is RequestState.PENDING and not cancelled.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            state = waiter.wait(request_id, min(remaining, WAIT)) or state
        # What is approved when it is asked for is used up by that.
        if not (waited and state is RequestState.APPROVED) or waiter.take(request_id):
            return Outcome(request_id, state, left)
        # The same call waited twice, and the other one went out. This one is asked about again.


async def hold_here(
    waiter: Waiter, asked: Asked, *, longest: float | None, gone: Callable[[], Awaitable[bool]]
) -> Outcome:
    """The same, in the server's event loop, without holding a thread."""
    until = None if longest is None else time.monotonic() + longest
    while True:
        request_id, state, left = await to_thread.run_sync(waiter.ask, asked)
        waited = state is RequestState.PENDING
        deadline = time.monotonic() + left
        deadline = deadline if until is None else min(deadline, until)
        while state is RequestState.PENDING and time.monotonic() < deadline:
            if await gone():
                break
            await anyio.sleep(STEP)
            state = waiter.wait(request_id, 0) or state
        if not (waited and state is RequestState.APPROVED) or await to_thread.run_sync(
            waiter.take, request_id
        ):
            return Outcome(request_id, state, left)


class Local:
    """In the server."""

    def __init__(self, approvals: Any) -> None:
        self._approvals = approvals

    def ask(self, asked: Asked) -> tuple[str, RequestState, float]:
        request = self._approvals.ask(asked)
        return request.id, request.state, _left(request)

    def wait(self, request_id: str, seconds: float) -> RequestState | None:
        deadline = time.monotonic() + seconds
        while True:
            state: RequestState | None = self._approvals.state(request_id)
            if state is not RequestState.PENDING or time.monotonic() >= deadline:
                return state
            time.sleep(STEP)

    def take(self, request_id: str) -> bool:
        return bool(self._approvals.take(request_id))


def _left(request: Any) -> float:
    passed = float((datetime.now(UTC) - request.ts).total_seconds())
    return max(0.0, float(request.timeout_s) - passed)


class Remote:
    """In ``gatehold wrap``, which asks the server."""

    def __init__(self, settings: Settings) -> None:
        self._client = httpx2.Client(
            base_url=f"{settings.local_url}/api",
            verify=settings.ssl_context(),
            trust_env=False,
            timeout=httpx2.Timeout(WAIT + 10, connect=2),
            headers={"Authorization": f"Bearer {settings.load_ingest_token()}"},
        )

    def ask(self, asked: Asked) -> tuple[str, RequestState, float]:
        body = {
            "session": asked.session.model_dump(mode="json"),
            "tool": asked.tool,
            "args_redacted": asked.args_redacted,
            "args_digest": asked.args_digest,
            "reason": asked.reason,
            "risk_summary": asked.risk_summary,
            "rule_id": asked.rule_id,
            "policy": asked.policy,
            "timeout_s": asked.timeout_s,
            "left_out": asked.left_out,
            "bound": asked.bound,
            "sends_to": asked.sends_to,
            "earlier": [read.model_dump(mode="json") for read in asked.earlier],
        }
        answer = self._client.post("/approval-requests", json=body).raise_for_status().json()
        return answer["id"], RequestState(answer["state"]), float(answer["seconds_left"])

    def wait(self, request_id: str, seconds: float) -> RequestState | None:
        try:
            answer = self._client.get(f"/approval-requests/{request_id}", params={"wait": seconds})
            return RequestState(answer.raise_for_status().json()["state"])
        except (httpx2.HTTPError, ValueError, KeyError):
            time.sleep(min(seconds, 1.0))  # the server may come back; the deadline still counts
            return None

    def take(self, request_id: str) -> bool:
        answer = self._client.post(f"/approval-requests/{request_id}/take")
        if answer.status_code == 404:
            return True  # a server that is older than this wrapper
        return bool(answer.raise_for_status().json()["taken"])
