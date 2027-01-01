"""``gatehold wrap``: runs a stdio MCP server and relays its traffic.

Policies are checked first. What they allow is passed on byte for byte, and then recorded. Plain
threads and blocking reads keep the added latency far below a millisecond.
"""

import json
import os
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import threading
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path, PurePath
from typing import Any
from uuid import uuid4

import httpx2
import structlog

from gatehold.config import Settings
from gatehold.control import RequestState
from gatehold.engine.analyze import Analyzer
from gatehold.engine.catalog import Catalog
from gatehold.events import Decision, Ruling, Transport
from gatehold.notify import tell
from gatehold.policy.files import named_files
from gatehold.policy.guard import Check, Guard, Snapshot, Source, refuse, subject
from gatehold.policy.pins import observe_command
from gatehold.policy.remote import RemotePolicies, UnknownPoliciesError
from gatehold.policy.window import Later, window_of
from gatehold.proxy.approval import Remote, Waiter, asked_for, hold, settle
from gatehold.proxy.conversation import Conversation, make_id
from gatehold.proxy.delivery import Delivery
from gatehold.proxy.recorder import Recorder
from gatehold.proxy.redact import redact_command

log = structlog.get_logger(__name__)

_READ_SIZE = 1 << 16
_LAUNCHERS = {"npx", "bunx", "uvx", "pipx", "uv", "npm", "pnpm", "yarn", "node", "bun", "deno"}
_LAUNCHER_WORDS = {"run", "exec", "dlx", "x", "tool"}


def server_name(command: Sequence[str]) -> str:
    """Guess a readable name: ``npx -y @scope/server-fs@1.2 ~/code`` is ``server-fs``."""
    program = PurePath(command[0]).name
    if program in _LAUNCHERS or program.startswith("python"):
        for argument in command[1:]:
            if not argument.startswith("-") and argument not in _LAUNCHER_WORDS:
                program = argument
                break
    return PurePath(program).name.split("@")[0] or program


def _lines(descriptor: int) -> Iterator[bytes]:
    """Complete lines as soon as they arrive, then whatever is left at the end."""
    parts: list[bytes] = []
    while chunk := os.read(descriptor, _READ_SIZE):
        *complete, rest = chunk.split(b"\n")
        for line in complete:
            yield b"".join([*parts, line, b"\n"])
            parts.clear()
        if rest:
            parts.append(rest)
    if parts:
        yield b"".join(parts)


def _write(descriptor: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(descriptor, view) :]


class _Output:
    """The agent's side. Both the server and Gatehold itself write to it, one line at a time."""

    def __init__(self, descriptor: int) -> None:
        self._descriptor = descriptor
        self._lock = threading.Lock()

    def write(self, data: bytes) -> None:
        with self._lock:
            _write(self._descriptor, data)


@dataclass
class Holder:
    """What holding calls for approval needs."""

    waiter: Waiter
    key: bytes
    longest: float | None
    held: dict[str, threading.Event] = field(default_factory=dict)
    """Calls that wait, by their JSON-RPC id, with what ends the wait early."""


def _cancelled(line: bytes) -> str | None:
    """The request that the agent no longer waits for, if the line says so."""
    if b"notifications/cancelled" not in line:
        return None
    try:
        message = json.loads(line)
        return json.dumps(message["params"]["requestId"])
    except (ValueError, KeyError, TypeError):
        return None


def _held_key(message: dict[str, Any]) -> str:
    # The ids of the agent's requests and of the server's are not related.
    return json.dumps(message.get("id")) if "method" in message else f"answer {message.get('id')}"


def _tell(
    line: bytes, conversation: Conversation, ruling: Ruling | None, request: str | None = None
) -> None:
    """Shows the person that a call was blocked or waits, without waiting for them."""
    try:
        if ruling is None:
            return
        tool, _ = subject(json.loads(line), conversation) or ("", None)
        what = f"{tool or 'a message'} on {conversation.server_name}"
        why = ruling.message
        path = "/activity?decision=block"
        if request and ruling.approval:
            why, path = ruling.approval.reason, f"/approvals?open={request}"
        tell(what, why, by="wrap", agent=conversation.info.agent_name,
             notice={"path": path, "request": request})  # fmt: skip
    except Exception as error:
        log.error("not_notified", error=type(error).__name__)


def _blocking(check: Check) -> Ruling | None:
    return next((one for one in check.rulings if one.decision is Decision.BLOCK), None)


def _hold(
    line: bytes,
    check: Check,
    target: _Output,
    output: _Output,
    guard: Guard,
    recorder: Recorder | None,
    conversation: Conversation,
    holder: Holder,
) -> None:
    """Runs in a thread of its own, so that the agent's other messages are not held up."""
    ruling = check.held
    assert ruling is not None  # noqa: S101 (only held calls come here)
    message = json.loads(line)
    key = _held_key(message)
    cancelled = holder.held.get(key) or threading.Event()
    outcome = None
    try:
        tool, arguments = subject(message, conversation) or ("", None)
        folder = str(Path.cwd())  # the server's too
        files = named_files(arguments, folder)
        asked = asked_for(conversation, ruling, tool, arguments, holder.key, files)
        outcome = hold(
            holder.waiter,
            asked,
            longest=holder.longest,
            cancelled=cancelled,
            waits=partial(_tell, line, conversation, ruling),
        )
        stopped = guard.stopped(conversation) if outcome.state is RequestState.APPROVED else None
        if stopped is None and named_files(arguments, folder) != files:
            stopped = (
                "Gatehold blocked this call: a file that it names was changed while a person "
                "looked at it. Make the call again, and they are asked again."
            )
        final = settle(line, check, outcome, stopped)
    except Exception as error:
        log.error("approval_not_asked", problem=type(error).__name__)
        unasked = (
            "Gatehold blocked this call: it needs a person's approval, "
            "which cannot be asked for now."
        )
        final = refuse(line, replace(ruling, approval=None, message=unasked))
    finally:
        holder.held.pop(key, None)
    if not final.blocked:
        guard.passed(line, conversation, final)
        target.write(line)
    elif final.instead:
        target.write(final.instead + b"\n")
    elif final.reply and not cancelled.is_set():
        output.write(final.reply + b"\n")
    if final.blocked and outcome is None:
        _tell(line, conversation, _blocking(final))  # nobody could be asked
    if recorder:
        recorder.record(conversation, line, from_agent=True, rulings=final.rulings)


def _relay_agent(
    target: _Output,
    output: _Output,
    guard: Guard,
    recorder: Recorder | None,
    conversation: Conversation,
    holder: Holder | None = None,
) -> None:
    for line in _lines(0):
        if line.isspace():
            target.write(line)
            continue
        if holder and holder.held and (waiting := _cancelled(line)) in holder.held:
            # The server never heard of the call, so it need not hear of this.
            holder.held[waiting].set()
            if recorder:
                recorder.record(conversation, line, from_agent=True)
            continue
        check = guard.check(line, conversation)
        if check.held is not None:
            if holder is None:
                unasked = "Gatehold blocked this call: it needs a person's approval."
                check = refuse(line, replace(check.held, approval=None, message=unasked))
            else:
                # Before the thread starts, so that a cancellation cannot come too early.
                holder.held[_held_key(json.loads(line))] = threading.Event()
                threading.Thread(
                    target=_hold,
                    args=(line, check, target, output, guard, recorder, conversation, holder),
                    name="gatehold-approval",
                    daemon=True,
                ).start()
                continue
        if not check.blocked:
            target.write(line)
        elif check.instead:
            target.write(check.instead + b"\n")
        elif check.reply:
            output.write(check.reply + b"\n")
        if check.blocked:
            _tell(line, conversation, _blocking(check))
        if recorder:
            recorder.record(conversation, line, from_agent=True, rulings=check.rulings)


def _relay_server(
    source: int,
    output: _Output,
    guard: Guard,
    recorder: Recorder | None,
    conversation: Conversation,
) -> None:
    for line in _lines(source):
        # A blocked server may still answer what it was asked before, but not ask anything.
        if not (guard.blocks_server(conversation.server_id) and b'"method"' in line):
            output.write(guard.answer(line, conversation))
        if recorder and not line.isspace():
            recorder.record(conversation, line, from_agent=False)


def _start_recorder(settings: Settings) -> tuple[Recorder, Delivery] | None:
    try:
        delivery = Delivery(settings)
    except Exception as error:
        # Monitoring must not stop the agent's tools from working (spec section 11).
        log.error("not_recording", error=str(error), effect="tool calls continue unmonitored")
        return None
    return Recorder(delivery), delivery


def _unknown(server_id: str) -> Snapshot:
    raise UnknownPoliciesError


LOOK_SECONDS = 5.0
"""How long new rules may wait for the window to be found. The console would otherwise learn of it
only with the next request, up to 25 seconds later."""


def _policies(settings: Settings, conversation: Conversation) -> Source:
    me = uuid4().hex

    def says() -> str:
        about: dict[str, object] = {"id": me, "host": conversation.host,
                                    "server": conversation.server_name,
                                    "folder": conversation.workspace}  # fmt: skip
        later = conversation.window
        if isinstance(later, Later) and later.ready:
            window = later()
            about |= {
                "looked": window.placed,
                "window": None if window.path is None else window.id,
                "kind": window.found.kind,
                "launcher": window.found.launcher,
                "above": window.found.above is not None,
                "older": window.with_older,
            }
        return json.dumps(about)

    def settle() -> None:
        if isinstance(conversation.window, Later):
            conversation.window.wait(LOOK_SECONDS)

    try:
        return RemotePolicies(settings, conversation.server_id, says, settle)
    except Exception as error:
        log.error("policies_not_available", error=str(error))
        return _unknown


def _pin_refusal(
    settings: Settings, conversation: Conversation, command: Sequence[str], executable: str
) -> str | None:
    """Why the server must not start, if its enforced pins say so. Gatehold only compares what
    is on this computer; if the server cannot be asked, the server starts."""
    try:
        observed = observe_command(command, executable)
        with httpx2.Client(
            verify=settings.ssl_context(),
            trust_env=False,
            timeout=httpx2.Timeout(5, connect=1),
            headers={"Authorization": f"Bearer {settings.load_ingest_token()}"},
        ) as client:
            body = {
                "session": conversation.info.model_dump(mode="json"),
                "observed": [item.model_dump(mode="json") for item in observed],
            }
            answer = client.post(f"{settings.local_url}/api/pins/check", json=body)
            found = answer.raise_for_status().json()
    except Exception as error:
        log.error("pins_not_checked", error=type(error).__name__)
        return None
    if not found["refused"]:
        return None
    return (
        f"the MCP server '{conversation.server_name}' differs from its pin, so it was not "
        f"started. {' '.join(found['problems'])}"
    )


def _key(settings: Settings) -> bytes:
    """The same for all wrappers of this computer, so that they recognise the same read."""
    try:
        return settings.load_ingest_token().encode()
    except Exception:
        return b""


def _holder(settings: Settings) -> Holder | None:
    try:
        return Holder(
            Remote(settings),
            settings.load_ingest_token().encode(),
            settings.approval_hold_seconds,
        )
    except Exception as error:
        log.error("approvals_not_available", error=type(error).__name__)
        return None


def _forward_signals(child: subprocess.Popen[bytes]) -> None:
    """Pass on requests to stop.

    Python runs signal handlers between two steps of the main thread. A signal that arrives just
    before that thread begins to wait for the server's output would be noticed only after the next
    output. So a thread of its own reads them from a pipe, into which they are written at once.
    """
    source, target = os.pipe()
    os.set_blocking(target, False)
    signal.set_wakeup_fd(target, warn_on_full_buffer=False)

    def forward() -> None:
        while numbers := os.read(source, 16):
            for number in numbers:
                child.send_signal(number)

    threading.Thread(target=forward, name="gatehold-signals", daemon=True).start()
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, lambda _number, _frame: None)


def workspace() -> str | None:
    """The name of the folder in which the agent started this, which is its project. Not the path,
    which says more about the computer than anyone needs."""
    try:
        folder = Path.cwd()
        if folder in (Path.home(), Path(folder.anchor)):
            return None  # an agent without a project, such as a desktop app
    except (OSError, RuntimeError):
        return None
    return folder.name[:100]


def wrap(settings: Settings, command: Sequence[str], name: str | None = None) -> int:
    """Run the server until it exits, and return its exit status."""
    executable = shutil.which(command[0])
    if executable is None:
        print(f"gatehold: command not found: {command[0]}", file=sys.stderr)
        return 127

    identity = redact_command(command)
    name = name or server_name(identity)
    host = socket.gethostname()
    conversation = Conversation(
        server_id=make_id(name, host, *identity),
        server_name=name,
        transport=Transport.STDIO,
        target=shlex.join(identity),
        host=host,
        client=f"process {os.getppid()}",
        workspace=workspace(),
        analyzer=Analyzer(Catalog.load(settings.catalog)),
        window=Later(
            partial(
                window_of, settings.windows_dir, os.getppid(), _key(settings), settings.known_agents
            ),
            _key(settings),
        ),
    )

    if refusal := _pin_refusal(settings, conversation, command, executable):
        print(f"gatehold: {refusal}", file=sys.stderr)
        return 1

    # The server has no business with the token that lets a process submit events.
    secret = ("GATEHOLD_INGEST_TOKEN", "GATEHOLD_ENROLLMENT_TOKEN", "GATEHOLD_API_TOKEN")
    environment = {k: v for k, v in os.environ.items() if k not in secret}
    recording = _start_recorder(settings)
    recorder = recording[0] if recording else None
    guard = Guard(_policies(settings, conversation), settings.policy_on_failure)
    output = _Output(1)

    child = subprocess.Popen(  # noqa: S603 (running the given command is the purpose)
        [executable, *command[1:]],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        env=environment,
        bufsize=0,
    )
    assert child.stdin is not None and child.stdout is not None  # noqa: S101 (narrows the types)
    child_stdin = child.stdin

    _forward_signals(child)

    holder = _holder(settings)

    def relay_input() -> None:
        try:
            target = _Output(child_stdin.fileno())
            _relay_agent(target, output, guard, recorder, conversation, holder)
        except OSError:
            pass  # the server has exited
        finally:
            child_stdin.close()  # tells the server that the agent is gone

    threading.Thread(target=relay_input, name="gatehold-input", daemon=True).start()
    try:
        _relay_server(child.stdout.fileno(), output, guard, recorder, conversation)
    except BrokenPipeError:
        child.terminate()  # nobody is left to read the answers
    status = child.wait()
    if isinstance(conversation.window, Later) and conversation.window.ready:
        conversation.window().close()
    if recording:
        recording[0].end(conversation)
        recording[0].close()
        recording[1].close()
    return status if status >= 0 else 128 - status
