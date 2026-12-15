"""``gatehold wrap``: runs a stdio MCP server and relays its traffic.

Policies are checked first. What they allow is passed on byte for byte, and then recorded. Plain
threads and blocking reads keep the added latency far below a millisecond.
"""

import os
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import threading
from collections.abc import Iterator, Sequence
from pathlib import PurePath

import structlog

from gatehold.config import Settings
from gatehold.engine.analyze import Analyzer
from gatehold.engine.catalog import Catalog
from gatehold.events import Transport
from gatehold.policy.guard import Guard, Snapshot, Source
from gatehold.policy.remote import RemotePolicies, UnknownPoliciesError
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


def _relay_agent(
    target: int,
    output: _Output,
    guard: Guard,
    recorder: Recorder | None,
    conversation: Conversation,
) -> None:
    for line in _lines(0):
        if line.isspace():
            _write(target, line)
            continue
        check = guard.check(line, conversation)
        if not check.blocked:
            _write(target, line)
        elif check.reply:
            output.write(check.reply + b"\n")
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


def _policies(settings: Settings, server_id: str) -> Source:
    try:
        return RemotePolicies(settings, server_id)
    except Exception as error:
        log.error("policies_not_available", error=str(error))
        return _unknown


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
        analyzer=Analyzer(Catalog.load(settings.catalog)),
    )

    # The server has no business with the token that lets a process submit events.
    secret = ("GATEHOLD_INGEST_TOKEN", "GATEHOLD_ENROLLMENT_TOKEN", "GATEHOLD_API_TOKEN")
    environment = {k: v for k, v in os.environ.items() if k not in secret}
    recording = _start_recorder(settings)
    recorder = recording[0] if recording else None
    guard = Guard(_policies(settings, conversation.server_id), settings.policy_on_failure)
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

    def relay_input() -> None:
        try:
            _relay_agent(child_stdin.fileno(), output, guard, recorder, conversation)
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
    if recording:
        recording[0].end(conversation)
        recording[0].close()
        recording[1].close()
    return status if status >= 0 else 128 - status
