"""Tells the person at this computer that something was blocked or waits for them, whatever they are
doing and whether or not the console is open.

What blocks runs on the person's computer: ``gatehold-hook`` and ``gatehold wrap``. They start this
as a process of its own (``tell``), so that no agent waits for it. The server may run elsewhere, or
in a container, and cannot show anything here.

The person can reject from the notification. To approve, it opens the request in the console:
whoever can read the ingest token can do what a notification does, and agents run on the same
computer. A notification that approves would let an agent approve its own calls.

This is imported by the hook, so it only needs the standard library until it shows something.
"""

import contextlib
import json
import os
import subprocess
import sys
import time
import unicodedata
from collections.abc import Callable, Iterator
from typing import Any

Json = dict[str, Any]

_told: dict[str, float] = {}
"""What this process told, and when."""

QUIET_FOR = 600.0
"""Seconds in which the same thing is not shown again. Agents try things more than once."""
SHOWN_FOR = 300
"""Seconds that a question stays on the screen, unless it is decided before."""
AT_ONCE = 4
"""Notifications that wait for their turn. An agent could otherwise cover the screen with them."""
POLL = 2.0

REJECT, APPROVE, LATER = "Reject", "Approve…", "Later"
SEE, CLOSE = "See why", "OK"


def _folder() -> str:
    home = os.path.realpath(os.path.expanduser("~"))
    return os.path.join(home, ".gatehold", "notify")


def enabled() -> bool:
    if os.environ.get("GATEHOLD_NOTIFY", "").lower() in ("0", "false", "off", "no"):
        return False
    return not os.path.exists(os.path.join(_folder(), "off"))


def switch(on: bool) -> None:
    os.makedirs(_folder(), mode=0o700, exist_ok=True)
    path = os.path.join(_folder(), "off")
    if on:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
    else:
        with open(path, "w", encoding="utf-8"):
            pass


def possible() -> bool:
    """Whether there is a screen that this knows how to use."""
    if sys.platform == "darwin":
        return True
    return sys.platform.startswith("linux") and bool(
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    )


def tell(what: str, why: str, *, by: str, agent: str = "", notice: Json | None = None) -> None:
    """Returns at once, and never fails: the call is blocked whether or not anyone is told.

    ``by`` says whose settings lead to the server: ``hook`` or ``wrap``. ``notice`` is what the
    server said: ``path`` in the console, and ``request`` if a person can decide."""
    if not possible() or not enabled():
        return
    now = time.monotonic()
    key = f"{(notice or {}).get('request')}\n{what}\n{why}"
    if now - _told.get(key, -QUIET_FOR) < QUIET_FOR:
        return  # before a process is started for it: ``gatehold wrap`` may block many calls
    _told[key] = now
    while len(_told) > 200:
        del _told[next(iter(_told))]
    item = {"what": what, "why": why, "agent": agent, "by": by, **(notice or {})}
    try:
        os.makedirs(_folder(), mode=0o700, exist_ok=True)
        process = subprocess.Popen(
            # Not from the repository, where a directory could be named like a module.
            [sys.executable, "-P", "-m", "gatehold.notify"],
            cwd=_folder(),
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        assert process.stdin is not None  # noqa: S101 (narrows the type)
        with process.stdin as pipe:
            pipe.write(json.dumps(item).encode("utf-8", "replace"))
    except OSError:
        pass
    else:
        # Python would otherwise warn that it still runs, which is the purpose.
        process.returncode = 0


# --- In the process of its own


def clean(text: object, longest: int) -> str:
    """Names come from agents and servers. They may not add lines, or turn the text around."""
    shown = "".join(
        " " if unicodedata.category(c) in ("Cc", "Zl", "Zp") else c
        for c in str(text)
        if unicodedata.category(c) not in ("Cf", "Cs", "Co")
    )
    shown = " ".join(shown.split())
    return shown if len(shown) <= longest else f"{shown[: longest - 1]}…"


def _is_new(key: str) -> bool:
    """Whether this was not shown lately."""
    import hashlib

    path = os.path.join(_folder(), "shown")
    os.makedirs(path, mode=0o700, exist_ok=True)
    now = time.time()
    for name in os.listdir(path):
        with contextlib.suppress(OSError):
            if now - os.stat(os.path.join(path, name)).st_mtime > QUIET_FOR:
                os.unlink(os.path.join(path, name))
    try:
        # Also right if two processes ask at the same time.
        mark = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()
        os.close(os.open(os.path.join(path, mark), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except FileExistsError:
        return False
    return True


@contextlib.contextmanager
def _locked(name: str, *, wait: bool) -> Iterator[bool]:
    import fcntl

    with open(os.path.join(_folder(), name), "w", encoding="utf-8") as file:
        try:
            fcntl.flock(file, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except OSError:
            yield False
        else:
            yield True


@contextlib.contextmanager
def _turn() -> Iterator[bool]:
    """One at a time, in turn. False if too many wait already."""
    for place in range(AT_ONCE):
        with _locked(f"place-{place}", wait=False) as free:
            if free:
                with _locked("screen", wait=True):
                    yield True
                return
    yield False


class Server:
    """Only what a notification needs."""

    def __init__(self, by: str) -> None:
        import httpx2

        if by == "hook":
            from gatehold.codeguard.hook import _settings

            kept = _settings()
            url, token = str(kept["url"]), str(kept["token"])
            verify: Any = True
            if certificate := kept.get("certificate"):
                import ssl

                verify = ssl.create_default_context()
                verify.load_verify_locations(certificate)
        else:
            from gatehold.config import Settings

            settings = Settings()
            url, token = settings.local_url, settings.load_ingest_token()
            verify = settings.ssl_context()
        self._client = httpx2.Client(
            base_url=f"{url.rstrip('/')}/api",
            headers={"Authorization": f"Bearer {token}"},
            verify=verify,
            trust_env=False,
            timeout=3,
        )

    def console(self) -> str:
        found = self._client.get("/notifications/console").raise_for_status().json()
        return str(found["address"]).rstrip("/")

    def state(self, request: str) -> str:
        """Also ``pending`` if the server cannot say."""
        import httpx2

        try:
            answer = self._client.get(f"/approval-requests/{request}")
            return "gone" if answer.status_code == 404 else str(answer.json()["state"])
        except (httpx2.HTTPError, ValueError, KeyError):
            return "pending"

    def reject(self, request: str) -> None:
        self._client.post(f"/approval-requests/{request}/reject").raise_for_status()


_ASK = """on run argv
set theButtons to {}
repeat with n from 4 to count of argv
set end of theButtons to item n of argv
end repeat
set theLast to item -1 of theButtons
set theAnswer to display alert (item 1 of argv) message (item 2 of argv) as critical ¬
buttons theButtons default button theLast giving up after ((item 3 of argv) as integer)
if gave up of theAnswer then return ""
return button returned of theAnswer
end run"""
"""Everything that is shown is an argument, so none of it is read as a program. The harmless button
is the default: somebody may be typing when this appears."""

_BANNER = """on run argv
display notification (item 2 of argv) with title (item 1 of argv)
end run"""


def _asking(title: str, text: str, buttons: list[str], seconds: int) -> list[str]:
    """The program that asks. It prints the button. The last one is harmless."""
    if sys.platform == "darwin":
        return ["/usr/bin/osascript", "-e", _ASK, title, text, str(seconds), *buttons]
    actions = [f"--action={button}={button}" for button in buttons[:-1]]
    return ["notify-send", "--app-name=Gatehold", "--urgency=critical", "--wait",
            f"--expire-time={seconds * 1000}", *actions, "--", title, _plain(text)]  # fmt: skip


def _banner(title: str, text: str) -> None:
    """Without buttons. It stays in the list of notifications."""
    if sys.platform == "darwin":
        command = ["/usr/bin/osascript", "-e", _BANNER, title, text]
    else:
        command = ["notify-send", "--app-name=Gatehold", "--", title, _plain(text)]
    subprocess.run(command, check=False, capture_output=True, timeout=10)  # noqa: S603


def _plain(text: str) -> str:
    """Desktops on Linux read markup."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def ask(
    title: str, text: str, buttons: list[str], seconds: int, still: Callable[[], bool]
) -> str | None:
    """The button, ``""`` if nobody pressed one, or None if it was decided elsewhere meanwhile."""
    process = subprocess.Popen(  # noqa: S603
        _asking(title, text, buttons, seconds), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    )
    until = time.monotonic() + seconds + 5
    while True:
        try:
            said, _ = process.communicate(timeout=POLL)
        except subprocess.TimeoutExpired:
            if still() and time.monotonic() < until:
                continue
            process.terminate()
            process.communicate()
            return None if time.monotonic() < until else ""
        pressed = said.decode("utf-8", "replace").strip()
        return pressed if pressed in buttons else ""


def _open(address: str) -> None:
    program = "/usr/bin/open" if sys.platform == "darwin" else "xdg-open"
    if address.startswith(("http://", "https://")):
        subprocess.run([program, address], check=False, capture_output=True, timeout=20)  # noqa: S603


def show(item: Json) -> None:
    request = str(item.get("request") or "")
    what, why = clean(item.get("what", ""), 120), clean(item.get("why", ""), 300)
    agent = clean(item.get("agent") or "An agent", 60)
    if not _is_new(request or f"{agent}\n{what}\n{why}"):
        return
    title = "Gatehold needs your decision" if request else "Gatehold blocked something"
    lead = f"{agent} waits: {what}" if request else f"{agent}: {what}"
    text = f"{lead}\n\n{why}" if why else lead
    with _turn() as mine:
        if not mine:
            _banner(title, f"{lead}. More is waiting in the console.")
            return
        server = _server(str(item.get("by")))
        if request and server is not None and server.state(request) != "pending":
            return  # decided while this waited for its turn
        buttons = [REJECT, APPROVE, LATER] if request else [SEE, CLOSE]
        if server is None:
            buttons = [CLOSE]
        pressed = ask(
            title,
            text,
            buttons,
            SHOWN_FOR if request else 60,
            lambda: not request or server is None or server.state(request) == "pending",
        )
    if pressed is None and server is not None and server.state(request) == "expired":
        _banner("Nobody decided in time", f"{lead}. It was denied.")
    elif pressed == "":
        _banner(title, lead)
    elif server is not None and pressed == REJECT:
        try:
            server.reject(request)
            _banner("Rejected", lead)
        except Exception:
            # Perhaps it is decided already. Nobody may believe that it was rejected if not.
            _banner("Gatehold could not reject this", "Decide in the console, under Approvals.")
    elif server is not None and pressed in (APPROVE, SEE):
        path = str(item.get("path") or "/approvals")
        try:
            _open(server.console() + (path if path.startswith("/") else "/approvals"))
        except Exception:
            _banner("Gatehold cannot be reached", "Start it, then open the console.")


def _server(by: str) -> Server | None:
    try:
        return Server(by)
    except Exception:
        return None  # this computer is not connected


def main() -> None:
    show(json.loads(sys.stdin.buffer.read(100_000)))


if __name__ == "__main__":
    main()
