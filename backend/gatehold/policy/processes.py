"""Which running program is the window that an agent works in.

``gatehold-hook`` uses this too, before and after what an agent does, so it only imports small parts
of the standard library.
"""

import hashlib
import os
import re
import sys
from collections.abc import Callable
from pathlib import Path, PurePath
from typing import NamedTuple


class Process(NamedTuple):
    pid: int
    started: str
    """Numbers of processes are used again. Together with this, they are not."""


def file_name(process: Process) -> str:
    """Of the notes about its window."""
    digest = hashlib.sha256(f"{host()}\0{process.pid}\0{process.started}".encode()).hexdigest()
    return f"{process.pid}-{host()}-{digest[:16]}.jsonl"


def host() -> str:
    # A container has process numbers of its own, and may share the folder with its host.
    return hashlib.sha256(os.uname().nodename.encode()).hexdigest()[:8]


def append(path: Path | str, line: bytes) -> None:
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        # One write, so that lines of several processes cannot mix.
        if os.write(descriptor, line) != len(line):
            raise OSError("the note was cut off")
    finally:
        os.close(descriptor)


class Running(NamedTuple):
    parent: int
    started: str
    command: str


_SHELLS = {"sh", "bash", "zsh", "dash", "fish", "ksh", "tcsh", "csh", "login"}
_HELPERS = {
    "bunx", "caffeinate", "command", "corepack", "disclaimer", "env", "gatehold", "nice", "nohup",
    "npm", "npx", "pipx", "pnpm", "pnpx", "script", "setsid", "stdbuf", "sudo", "time", "timeout",
    "uv", "uvx", "yarn", "yarnpkg",
}  # fmt: skip
_INTERPRETERS = re.compile(r"^(?:node|bun|deno|python[\d.]*|ruby)$", re.IGNORECASE)
_SCRIPT = re.compile(r"(?:\.(?:c|m)?js|\.py)$|-cli$")


def is_helper(command: str) -> bool:
    """Whether a process only starts others. An agent installed with npm runs as ``node`` too, so
    what decides is the script."""
    words = command.split()
    if not words:
        return True
    # Programs in folders with spaces, such as ``/Applications/My App.app/...``.
    program = PurePath(command.split(" -")[0]).name if command.startswith("/") else words[0]
    names = {PurePath(words[0].lstrip("-")).name, program.lstrip("-")}
    if names & (_SHELLS | _HELPERS):
        return True
    if not any(_INTERPRETERS.match(name) for name in names):
        return False
    script = next((word for word in words[1:] if not word.startswith("-")), "")
    if script in ("run", "x", "exec"):  # bun and deno
        return False
    stem = PurePath(script).name
    while (shorter := _SCRIPT.sub("", stem)) != stem:
        stem = shorter
    return stem in _HELPERS


def find_window(look: Callable[[int], Running | None], start: int) -> Process | None:
    """The nearest process above ``start`` that is not only a helper."""
    pid = start
    for _ in range(50):
        found = look(pid)
        if found is None or pid <= 1:
            return None
        if not is_helper(found.command):
            return Process(pid, found.started)
        pid = found.parent
    return None


def _from_proc(pid: int, boot: str) -> Running | None:
    entry = f"/proc/{pid}"
    try:
        stat = Path(entry, "stat").read_text()
        command = Path(entry, "cmdline").read_bytes().replace(b"\0", b" ")
    except OSError:
        return None  # it ended meanwhile
    # The name, in brackets, can contain anything.
    fields = stat[stat.rfind(")") + 2 :].split()
    return Running(int(fields[1]), f"{boot} {fields[19]}", command.decode(errors="replace").strip())


def _boot() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def _from_ps(*which: str) -> dict[int, Running]:
    import subprocess

    output = subprocess.run(  # noqa: S603
        ["/bin/ps", *which, "-ww", "-o", "pid=,ppid=,lstart=,command="],
        capture_output=True,
        timeout=5,
        check=False,  # it fails if the process is gone
        # The start time is text, and must not depend on who asks.
        env={"LC_ALL": "C", "TZ": "UTC"},
    ).stdout.decode(errors="replace")
    found = {}
    for line in output.splitlines():
        words = line.split(None, 7)
        if len(words) == 8:
            found[int(words[0])] = Running(int(words[1]), " ".join(words[2:7]), words[7])
    return found


def running_processes() -> dict[int, Running]:
    if sys.platform == "linux":
        boot = _boot()
        pids = [int(entry.name) for entry in os.scandir("/proc") if entry.name.isdecimal()]
        return {pid: found for pid in pids if (found := _from_proc(pid, boot))}
    found = _from_ps("-ax")
    if not found:
        raise OSError("ps lists no processes")
    return found


def one_process(pid: int) -> Running | None:
    """Much quicker than all of them."""
    if sys.platform == "linux":
        return _from_proc(pid, _boot())
    return _from_ps("-p", str(pid)).get(pid)
