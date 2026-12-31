"""Which running program is the window that an agent works in.

``gatehold-hook`` uses this too, before and after what an agent does, so it only imports small parts
of the standard library.
"""

import hashlib
import os
import re
import sys
from collections.abc import Callable, Collection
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


class Running(NamedTuple):
    parent: int
    started: str
    command: str
    words: tuple[str, ...] = ()
    """The same with the borders between its words, if they are known: folders can have spaces."""


_SHELLS = {"sh", "bash", "zsh", "dash", "fish", "ksh", "tcsh", "csh", "login"}
_HELPERS = {
    "bunx", "caffeinate", "command", "corepack", "disclaimer", "env", "gatehold", "nice", "nohup",
    "mcp-remote", "npm", "npx", "pipx", "pnpm", "pnpx", "script", "setsid", "stdbuf", "sudo",
    "time", "timeout", "uv", "uvx", "yarn", "yarnpkg",
}  # fmt: skip
_INTERPRETERS = re.compile(r"^(?:node|bun|deno|python[\d.]*|ruby)$", re.IGNORECASE)
_SCRIPT = re.compile(r"(?:\.(?:c|m)?js|\.py)$|-cli$")


def _parts(running: Running | str) -> tuple[str, str, str]:
    """The program, how a command line without borders begins, and what an interpreter runs."""
    text = running if isinstance(running, str) else running.command
    words = [] if isinstance(running, str) else [word for word in running.words if word]
    # A program can replace what is shown of it by a text of its own, such as "npm exec x".
    exact = bool(words) and (
        " -" not in words[0] if words[0].startswith("/") else " " not in words[0]
    )
    if not exact:
        words = text.split() or [""]
    # Programs in folders with spaces, such as ``/Applications/My App.app/...``.
    program = text.split(" -")[0].strip() if not exact and text.startswith("/") else words[0]
    script = ""
    if _INTERPRETERS.match(PurePath(words[0]).name):
        script = next((word for word in words[1:] if not word.startswith("-")), "")
    return program, words[0], script


def is_helper(running: Running | str) -> bool:
    """Whether a process only starts others. An agent installed with npm runs as ``node`` too, so
    what decides is the script."""
    program, first, script = _parts(running)
    if not first:
        return True
    names = {PurePath(first.lstrip("-")).name, PurePath(program).name.lstrip("-")}
    if names & (_SHELLS | _HELPERS):
        return True
    if not any(_INTERPRETERS.match(name) for name in names):
        return False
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


def forwards(running: Running | str) -> bool:
    program, first, _ = _parts(running)
    return bool({PurePath(program).name, PurePath(first).name.rstrip(":")} & _FORWARDERS)


# --- Agents

CLAUDE_CODE, CLAUDE, CODEX, VS_CODE, CURSOR = "Claude Code", "Claude", "Codex", "VS Code", "Cursor"
EDITORS = (VS_CODE, CURSOR)
"""Their window is the process that runs extensions, which can start anew behind the same window."""
_NAMED = {"claude": CLAUDE_CODE, "Claude": CLAUDE, "codex": CODEX}
_AGENTS = [
    (CLAUDE_CODE, re.compile(r"/claude/versions/[\w.-]+$|@anthropic-ai/claude-code/")),
    (CODEX, re.compile(r"(?:^|/)codex-(?:aarch64|x86_64)[\w-]*$|@openai/codex/")),
    (VS_CODE, re.compile(r"(?:^|/)Code(?: - \w+)? Helper \(Plugin\)$")),
    (CURSOR, re.compile(r"(?:^|/)Cursor Helper \(Plugin\)$")),
]
_EXTENSIONS = re.compile(r"--type=(?:extensionHost|utility\b.*\bnode\.mojom\.NodeService)")
"""On Linux, and where an editor works on another computer."""


def program_name(running: Running | str) -> str:
    """For people, without its arguments, which can be secret."""
    program, _, script = _parts(running)
    return PurePath(script or program).name[:100]


def agent_kind(running: Running | str, known: Collection[str] = ()) -> str | None:
    """Which agent this program is. ``known`` are names of programs that a person added."""
    program, first, script = _parts(running)
    command = running if isinstance(running, str) else running.command
    if (name := _NAMED.get(PurePath(program).name)) and not script:
        return name
    if script and (name := _NAMED.get(PurePath(script).name)):
        return name
    for name, pattern in _AGENTS:
        if pattern.search(program) or (script and pattern.search(script)):
            return name
    if _EXTENSIONS.search(command):
        return CURSOR if "cursor" in command.lower() else VS_CODE
    names = {PurePath(program).name, PurePath(first).name, PurePath(script).name}
    return next((name for name in known if name in names), None)


class Found(NamedTuple):
    """What is above a program that belongs to an agent."""

    window: Process | None = None
    kind: str | None = None
    """Of the window. Without one, of the nearest agent above."""
    launcher: str | None = None
    """The program because of which nobody can tell whose window it is."""
    above: Process | None = None
    """The nearest agent, if ``launcher`` is in between."""
    parent: Process | None = None
    """Of the window."""
    ancestors: tuple[Process, ...] = ()


def locate(look: Callable[[int], Running | None], start: int, known: Collection[str] = ()) -> Found:
    """The nearest process above ``start`` that is not only a helper, if it is an agent. Anything
    else, such as a tunnel, would be a window of its own without any notes."""
    pid = start
    ancestors: list[Process] = []
    window = above = parent = None
    kind = launcher = None
    for _ in range(50):
        found = look(pid)
        if found is None or pid <= 1:
            break
        here = Process(pid, found.started)
        ancestors.append(here)
        agent = agent_kind(found, known)
        if window is None and above is None:
            if agent and launcher is None:
                window, kind = here, agent
            elif agent:
                above, kind = here, agent
            elif launcher is None and not is_helper(found):
                launcher = program_name(found)
        elif window is not None and parent is None:
            parent = here
        pid = found.parent
    return Found(window, kind, launcher, above, parent, tuple(ancestors))


def find_window(
    look: Callable[[int], Running | None], start: int, known: Collection[str] = ()
) -> Process | None:
    return locate(look, start, known).window


def older_wrappers(
    processes: dict[int, Running], window: Process, here: Collection[int]
) -> set[int]:
    """Running ``gatehold wrap`` processes of a window that do not say that they are there: from
    before they did. ``here`` are the numbers of those that do."""
    wrappers = {
        pid
        for pid, found in processes.items()
        if re.search(r"(?:^|/|\s)gatehold wrap\s", f"{found.command} ")
    }
    fine = {window.pid}
    for pid in here:
        while pid in processes and pid not in fine:  # and what started it, such as ``uv run``
            fine.add(pid)
            pid = processes[pid].parent
    old = set()
    for pid in wrappers - fine:
        above = processes[pid].parent
        for _ in range(50):
            if above == window.pid:
                old.add(pid)
                break
            if above not in processes:
                break
            above = processes[above].parent
    return old


def _from_proc(pid: int, boot: str) -> Running | None:
    entry = f"/proc/{pid}"
    try:
        stat = Path(entry, "stat").read_text()
        words = Path(entry, "cmdline").read_bytes().decode(errors="replace").split("\0")
    except OSError:
        return None  # it ended meanwhile
    # The name, in brackets, can contain anything.
    fields = stat[stat.rfind(")") + 2 :].split()
    command = " ".join(words).strip()
    return Running(int(fields[1]), f"{boot} {fields[19]}", command, tuple(words))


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


def among(processes: dict[int, Running]) -> Callable[[int], Running | None]:
    """To look one up. ``ps`` does not tell where a word ends, so that is asked separately."""

    def look(pid: int) -> Running | None:
        found = processes.get(pid)
        if found is None or found.words:
            return found
        try:
            exact = _from_macos(pid)
        except (OSError, ValueError):
            return found
        return exact if exact and exact.started == found.started else found

    return look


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
    after = raw[4 + raw[4:].index(b"\0") :].lstrip(b"\0")
    words = after.decode(errors="replace").split("\0", count)[:count]
    # Names of days and months in English, whatever the language is.
    when = time.asctime(time.gmtime(started)).split()
    return Running(parent, " ".join(when), " ".join(words), tuple(words))


# --- Who is at the other end of a connection


# Both ports count: a port can have several connections at once, to different servers and of
# different programs, and finished ones linger.


def _ports(listing: str) -> dict[tuple[int, int], str]:
    """The sockets in one of Linux's lists, by their own port and the one at the other end."""
    found = {}
    for line in listing.splitlines()[1:]:
        words = line.split()
        own, other = (int(word.rpartition(":")[2], 16) for word in words[1:3])
        if words[9] != "0":  # finished
            found[own, other] = words[9]
    return found


def _owner_linux(port: int, to: int) -> int | None:
    for name in ("tcp", "tcp6"):
        inode = _ports(Path("/proc/net", name).read_text()).get((port, to))
        if inode is None:
            continue
        wanted = f"socket:[{inode}]"
        for entry in Path("/proc").iterdir():
            if entry.name.isdecimal():
                try:
                    files = list(Path(entry, "fd").iterdir())
                    if any(str(one.readlink()) == wanted for one in files):
                        return int(entry.name)
                except OSError:
                    continue  # it ended, or belongs to somebody else
    return None


def _owner_macos(port: int, to: int) -> int | None:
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
            (other,) = struct.unpack_from("!H", socket, 264)
            (own,) = struct.unpack_from("!H", socket, 268)
            if about == 2 and (own, other) == (port, to):  # TCP
                return int(pid)
    return None


def _owner_lsof(port: int, to: int) -> int | None:
    import subprocess

    listing = subprocess.run(  # noqa: S603
        ["/usr/sbin/lsof", "-nP", f"-iTCP:{port}", "-Fpn"],
        capture_output=True, timeout=5, check=False,
    ).stdout.decode(errors="replace")  # fmt: skip
    pid = None
    for line in listing.splitlines():
        if line.startswith("p"):
            pid = int(line[1:])
        elif line.startswith("n"):
            own, _, other = line.partition("->")
            if own.endswith(f":{port}") and other.endswith(f":{to}"):
                return pid
    return None


def behind(port: int, to: int, known: Collection[str] = ()) -> Found:
    """The window that opened a connection on this computer, by the port at its end and the one
    it leads to. Without one if that cannot be found out, such as for a connection that somebody
    passes on."""
    if sys.platform == "linux":
        owner = _owner_linux(port, to)
    elif sys.platform == "darwin":
        owner = _owner_macos(port, to) or _owner_lsof(port, to)
    else:
        owner = None
    if owner is None:
        return Found()
    process = one_process(owner)
    if process is None or forwards(process):
        return Found(launcher=program_name(process) if process else None)
    return locate(one_process, owner, known)


def window_behind(port: int, to: int, known: Collection[str] = ()) -> Process | None:
    return behind(port, to, known).window
