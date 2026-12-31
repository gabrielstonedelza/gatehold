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
    "mcp-remote", "npm", "npx", "pipx", "pnpm", "pnpx", "script", "setsid", "stdbuf", "sudo",
    "time", "timeout", "uv", "uvx", "yarn", "yarnpkg",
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


_FORWARDERS = {
    "ssh", "sshd", "nginx", "caddy", "haproxy", "traefik", "envoy", "cloudflared", "ngrok",
    "tailscaled", "docker", "docker-proxy", "com.docker.backend", "vpnkit-bridge", "colima",
    "limactl",
}  # fmt: skip
"""They pass on what others send. Whose window it is, nobody can tell."""


def forwards(command: str) -> bool:
    program = PurePath(command.split(" -")[0]).name if command.startswith("/") else command
    return bool(
        {program, *(PurePath(word).name.rstrip(":") for word in command.split()[:1])} & _FORWARDERS
    )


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
    # The system does not tell everything about programs of others, but ``ps`` may ask.
    return _from_macos(pid) or _from_ps("-p", str(pid)).get(pid)


def _from_macos(pid: int) -> Running | None:
    """The same as ``ps`` says, without starting it."""
    if sys.platform != "darwin":
        return None
    import ctypes
    import struct
    import time

    about = (ctypes.c_byte * 136)()
    process = ctypes.CDLL("/usr/lib/libproc.dylib")
    if process.proc_pidinfo(pid, 3, ctypes.c_uint64(0), about, 136) != 136:
        return None
    (parent,) = struct.unpack_from("I", about, 16)
    (started,) = struct.unpack_from("Q", about, 120)
    size = ctypes.c_size_t(1_048_576)
    text = ctypes.create_string_buffer(size.value)
    which = (ctypes.c_int * 3)(1, 49, pid)  # its arguments
    system = ctypes.CDLL("/usr/lib/libSystem.dylib")
    if system.sysctl(which, 3, text, ctypes.byref(size), None, ctypes.c_size_t(0)) != 0:
        return None
    raw = text.raw[: size.value]
    (count,) = struct.unpack_from("i", raw)
    words = raw[4 + raw[4:].index(b"\0") :].lstrip(b"\0").split(b"\0", count)[:count]
    # Names of days and months in English, whatever the language is.
    when = time.asctime(time.gmtime(started)).split()
    return Running(parent, " ".join(when), b" ".join(words).decode(errors="replace"))


# --- Who is at the other end of a connection


def _ports(listing: str) -> dict[int, str]:
    """The sockets in one of Linux's lists, by their own port."""
    found = {}
    for line in listing.splitlines()[1:]:
        words = line.split()
        found[int(words[1].rpartition(":")[2], 16)] = words[9]
    return found


def _owner_linux(port: int) -> int | None:
    for name in ("tcp", "tcp6"):
        inode = _ports(Path("/proc/net", name).read_text()).get(port)
        if inode is None or inode == "0":
            continue
        wanted = f"socket:[{inode}]"
        for entry in os.scandir("/proc"):
            if entry.name.isdecimal():
                try:
                    files = list(Path(entry.path, "fd").iterdir())
                    if any(str(one.readlink()) == wanted for one in files):
                        return int(entry.name)
                except OSError:
                    continue  # it ended, or belongs to somebody else
    return None


def _owner_macos(port: int) -> int | None:
    """What ``lsof`` does, ten times as fast."""
    import ctypes
    import struct

    system = ctypes.CDLL("/usr/lib/libproc.dylib")
    pids = (ctypes.c_int * 20_000)()
    count = system.proc_listallpids(pids, ctypes.sizeof(pids))
    files = (ctypes.c_byte * (8 * 10_000))()
    socket = (ctypes.c_byte * 1024)()
    for pid in pids[: max(count, 0)]:
        size = system.proc_pidinfo(pid, 1, ctypes.c_uint64(0), files, ctypes.sizeof(files))
        for at in range(0, max(size, 0), 8):
            number, kind = struct.unpack_from("iI", files, at)
            if kind != 2:  # not a socket
                continue
            if system.proc_pidfdinfo(pid, number, 3, socket, ctypes.sizeof(socket)) < 280:
                continue
            (about,) = struct.unpack_from("i", socket, 256)
            (own,) = struct.unpack_from("!H", socket, 268)
            if about == 2 and own == port:  # TCP
                return int(pid)
    return None


def _owner_lsof(port: int) -> int | None:
    import subprocess

    listing = subprocess.run(  # noqa: S603
        ["/usr/sbin/lsof", "-nP", f"-iTCP:{port}", "-Fpn"],
        capture_output=True, timeout=5, check=False,
    ).stdout.decode(errors="replace")  # fmt: skip
    pid = None
    for line in listing.splitlines():
        if line.startswith("p"):
            pid = int(line[1:])
        elif line.startswith("n") and line.partition("->")[0].endswith(f":{port}"):
            return pid
    return None


def window_behind(port: int) -> Process | None:
    """The window that opened a connection on this computer, by the port at its end. None if that
    cannot be found out, such as for a connection that somebody passes on."""
    if sys.platform == "linux":
        owner = _owner_linux(port)
    elif sys.platform == "darwin":
        owner = _owner_macos(port) or _owner_lsof(port)
    else:
        owner = None
    if owner is None:
        return None
    process = one_process(owner)
    if process is None or forwards(process.command):
        return None
    return find_window(one_process, owner)
