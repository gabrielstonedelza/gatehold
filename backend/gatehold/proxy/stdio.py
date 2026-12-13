"""``gatehold wrap``: runs a stdio MCP server and relays its traffic.

Each message is passed on before it is recorded, byte for byte. Plain threads and blocking reads
keep the added latency far below a millisecond.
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
from types import FrameType

import structlog

from gatehold.config import Settings
from gatehold.engine.analyze import Analyzer
from gatehold.engine.catalog import Catalog
from gatehold.events import Transport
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


def _relay(
    source: int, target: int, recorder: Recorder | None, conversation: Conversation, *, agent: bool
) -> None:
    for line in _lines(source):
        _write(target, line)
        if recorder and not line.isspace():
            recorder.record(conversation, line, from_agent=agent)


def _start_recorder(settings: Settings) -> tuple[Recorder, Delivery] | None:
    try:
        delivery = Delivery(settings)
    except Exception as error:
        # Monitoring must not stop the agent's tools from working (spec section 11).
        log.error("not_recording", error=str(error), effect="tool calls continue unmonitored")
        return None
    return Recorder(delivery), delivery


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
    environment = {k: v for k, v in os.environ.items() if k != "GATEHOLD_INGEST_TOKEN"}
    recording = _start_recorder(settings)
    recorder = recording[0] if recording else None

    child = subprocess.Popen(  # noqa: S603 (running the given command is the purpose)
        [executable, *command[1:]],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        env=environment,
        bufsize=0,
    )
    assert child.stdin is not None and child.stdout is not None  # noqa: S101 (narrows the types)
    child_stdin = child.stdin

    def forward_signal(number: int, _frame: FrameType | None) -> None:
        child.send_signal(number)

    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, forward_signal)

    def relay_input() -> None:
        try:
            _relay(0, child_stdin.fileno(), recorder, conversation, agent=True)
        except OSError:
            pass  # the server has exited
        finally:
            child_stdin.close()  # tells the server that the agent is gone

    threading.Thread(target=relay_input, name="gatehold-input", daemon=True).start()
    try:
        _relay(child.stdout.fileno(), 1, recorder, conversation, agent=False)
    except BrokenPipeError:
        child.terminate()  # nobody is left to read the answers
    status = child.wait()
    if recording:
        recording[0].end(conversation)
        recording[0].close()
        recording[1].close()
    return status if status >= 0 else 128 - status
