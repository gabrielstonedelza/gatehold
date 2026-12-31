"""``gatehold-hook``: what Claude Code and git run before and after a change (addendum 02, section
2). ``gatehold install`` sets it up.

It runs before every edit of an agent, so it starts quickly: it only imports small parts of the
standard library, and everything else where it is needed. The server does the judging. When the
server cannot be reached, this judges alone by the same rules, and in strict mode also refuses
changes to sensitive files, because nobody would look at them.
"""

import json
import os
import sys
from typing import Any

MAX_FILE = 3_900_000
"""Characters of a file that are sent. The server takes a little more."""
MAX_SNAPSHOT_FILES = 300
MAX_SNAPSHOT = 8_000_000
MAX_READING = 1_000_000
MAX_DIFF = 15_000_000
MAX_COMMITS = 100
"""Looked at in one push, the newest."""
QUIET_FOR = 600
"""Seconds between two warnings that the server cannot be reached."""
KEPT_LEAKS = 50
"""Diffs whose result is kept: a commit is looked at before, after, and when it is pushed."""

Json = dict[str, Any]


class UnreachableError(Exception):
    """The server did not judge. The text says why, for people."""


# --- What this computer knows


def _home() -> str:
    return os.path.realpath(os.path.expanduser("~"))


def _state(name: str) -> str:
    return os.path.join(_home(), ".gatehold", "hooks", name)


def _load(path: str) -> Json:
    try:
        with open(path, encoding="utf-8") as file:
            found = json.load(file)
            return found if isinstance(found, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(path: str, content: Json) -> None:
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        temporary = f"{path}.{os.getpid()}"
        with open(temporary, "w", encoding="utf-8") as file:
            json.dump(content, file)
        os.replace(temporary, path)
    except OSError:
        pass  # only kept for later


def _read(path: str) -> str | None:
    """As text, or None if there is no such file."""
    try:
        with open(path, "rb") as file:
            return file.read(MAX_FILE).decode("utf-8", "replace")
    except OSError:
        return None


class Repository:
    """Found without running git, which takes longer than the rest of this program."""

    def __init__(self, start: str, fallback: str | None = None) -> None:
        """``fallback`` is the project, for a file that is in no repository."""
        self.root = os.path.realpath(fallback or start)
        self.git: str | None = None
        """The directory with this checkout's HEAD."""
        self.common: str | None = None
        """The directory with the configuration and the hooks."""
        if not self._find(os.path.realpath(start)) and fallback:
            self._find(self.root)

    def _find(self, at: str) -> bool:
        while True:
            marker = os.path.join(at, ".git")
            if os.path.isdir(marker):
                self.root, self.git, self.common = at, marker, marker
                return True
            if os.path.isfile(marker) and (text := _read(marker)) and text.startswith("gitdir:"):
                self.root = at
                self.git = os.path.realpath(os.path.join(at, text[7:].strip()))
                shared = _read(os.path.join(self.git, "commondir"))
                self.common = (
                    os.path.realpath(os.path.join(self.git, shared.strip())) if shared else self.git
                )
                return True
            above = os.path.dirname(at)
            if above == at:
                return False
            at = above

    @property
    def first_checkout(self) -> str | None:
        """For a further checkout (``git worktree``) of the repository."""
        if self.common and self.common != self.git and self.common.endswith("/.git"):
            return self.common[: -len("/.git")]
        return None

    def info(self) -> Json:
        import re
        import socket

        found: Json = {"root": self.root, "host": socket.gethostname(), "home": _home()}
        if first := self.first_checkout:
            found["checkout_of"] = first
            found["name"] = os.path.basename(first)[:200]
        if self.git and self.common:
            head = (_read(os.path.join(self.git, "HEAD")) or "").strip()
            if head.startswith("ref: refs/heads/"):
                found["branch"] = head[len("ref: refs/heads/") :][:500]
            config = _read(os.path.join(self.common, "config")) or ""
            section = re.search(r'\[remote "origin"\]([^\[]*)', config)
            url = re.search(r"^\s*url\s*=\s*(\S+)", section[1], re.MULTILINE) if section else None
            if url:
                found["remote_url"] = url[1][:2_000]
        return found

    @property
    def key(self) -> str:
        return self.first_checkout or self.root

    def mode(self) -> str:
        """As the server last said. Strict until it has said something."""
        return str(_load(_state("modes.json")).get(self.key, "strict"))

    def remember(self, mode: str) -> None:
        path = _state("modes.json")
        modes = _load(path)
        if modes.get(self.key) != mode:
            modes[self.key] = mode
            _save(path, modes)

    def run(self, *arguments: str, timeout: float = 5.0, feed: bytes | None = None) -> bytes | None:
        """What git says, or None if it fails."""
        import subprocess

        try:
            done = subprocess.run(  # noqa: S603
                ["git", "-c", "core.fsmonitor=false", "-c", "core.quotePath=false", *arguments],  # noqa: S607
                cwd=self.root,
                input=feed,
                stdin=None if feed is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=timeout,
                env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return done.stdout if done.returncode == 0 else None


# --- The server


def _post(path: str, body: Json, *, timeout: float = 8.0) -> Json:
    """Plain sockets: importing an HTTP client takes longer than the whole request."""
    import socket

    settings = _load(os.path.join(_home(), ".gatehold", "hook.json"))
    url, token = settings.get("url"), settings.get("token")
    if not url or not token:
        raise UnreachableError("this computer is not connected. Run: gatehold install claude-code")
    scheme, _, rest = str(url).partition("://")
    place, _, prefix = rest.partition("/")
    host, port = place, 443 if scheme == "https" else 80
    if ":" in place.rpartition("]")[2]:
        host, _, number = place.rpartition(":")
        port = int(number)
    # Invalid characters are replaced, so that they are no way to keep code from being read.
    content = json.dumps(body, ensure_ascii=False).encode("utf-8", "replace")
    headers = [
        f"POST /{prefix}{'/' if prefix else ''}api/code/{path} HTTP/1.0",
        f"Host: {place}",
        f"Authorization: Bearer {token}",
        "Content-Type: application/json",
        f"Content-Length: {len(content)}",
        "User-Agent: gatehold-hook",
    ]
    if enrollment := settings.get("enrollment"):
        headers.append(f"X-Gatehold-Enrollment: {enrollment}")
    if any("\r" in line or "\n" in line for line in headers):
        raise UnreachableError("its settings are damaged. Run: gatehold install claude-code")
    try:
        with socket.create_connection((host.strip("[]"), port), timeout=1.5) as plain:
            plain.settimeout(timeout)
            connection = plain
            if scheme == "https":
                import ssl

                context = ssl.create_default_context()
                if certificate := settings.get("certificate"):
                    context.load_verify_locations(certificate)
                connection = context.wrap_socket(plain, server_hostname=host.strip("[]"))
            connection.sendall("\r\n".join(headers).encode() + b"\r\n\r\n" + content)
            answer = b""
            while part := connection.recv(65_536):
                answer += part
    except (OSError, ValueError) as error:
        raise UnreachableError(f"it cannot be reached at {url} ({type(error).__name__})") from None
    head, _, text = answer.partition(b"\r\n\r\n")
    status = head[:20].split(b" ")[1:2]
    if status == [b"204"]:
        return {}
    if status in ([b"401"], [b"403"]):
        raise UnreachableError("it refused this computer. Run: gatehold install claude-code")
    try:
        found = json.loads(text) if status == [b"200"] else None
    except ValueError:
        found = None
    if not isinstance(found, dict):
        raise UnreachableError(f"it answered {b''.join(status).decode('ascii', 'replace')}")
    return found


def try_connection() -> str | None:
    """What is wrong, if something is."""
    import socket

    session = {"client_session": "installation"}
    body: Json = {"host": socket.gethostname(), "session": session, "tool": "none", "text": ""}
    try:
        _post("readings", body, timeout=3.0)
    except UnreachableError as error:
        return str(error)
    return None


# --- Judging alone


def _judge_alone(
    repository: Repository, paths: list[str], command: str | None = None, cwd: str = ""
) -> str | None:
    """Why the change may not be made, if so."""
    from gatehold.codeguard.names import CodeMode
    from gatehold.codeguard.paths import located
    from gatehold.codeguard.rules import Action, action_in, check_path, refusal
    from gatehold.codeguard.zones import classify

    try:
        mode = CodeMode(repository.mode())
    except ValueError:
        mode = CodeMode.STRICT
    if mode is CodeMode.MONITOR:
        return None
    root, home = repository.root, _home()
    places = [located(path, root, home) for path in paths]
    found = [one for place in places if (one := check_path(place))]
    if command is not None:
        from gatehold.codeguard.commands import check_command

        found += check_command(command, cwd, root, home)
    insists = [one for one in found if action_in(mode, one.rule) > Action.ALERT]
    if insists:
        return refusal(insists)
    if mode is CodeMode.STRICT:
        for place in places:
            for zone, why in classify(place).items():
                return (
                    f"Gatehold blocked this: {place} is sensitive ({zone.value}: {why}), and the "
                    "Gatehold server that would check the change cannot be reached. Changes to "
                    "other files are possible. Tell the person, so that they can start it again."
                )
    return None


def _may_warn() -> bool:
    """Not with every command while the server is away."""
    import time

    path = _state("warned")
    try:
        if time.time() - os.stat(path).st_mtime < QUIET_FOR:
            return False
    except OSError:
        pass
    _save(path, {})
    return True


# --- Claude Code


def _print(content: Json) -> None:
    sys.stdout.write(json.dumps(content))


def _deny(reason: str) -> None:
    _print(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        }
    )


def _tell(event: str, message: str) -> None:
    """The agent gets this along with the result."""
    if message:
        _print({"hookSpecificOutput": {"hookEventName": event, "additionalContext": message}})


def _session(call: Json) -> Json:
    return {"agent_name": "claude-code", "client_session": str(call["session_id"])[:200]}


def _before(call: Json, report: str, body: Json, repository: Repository, **alone: Any) -> bool:
    """Whether the call may go on. Says nothing if so, because an ``allow`` would also skip the
    questions that Claude Code asks the person."""
    try:
        verdict = _post(report, body)
    except UnreachableError as error:
        reason = _judge_alone(repository, **alone)
        if reason:
            _deny(reason)
        elif _may_warn():
            _print(
                {
                    "systemMessage": f"Gatehold does not check what Claude does now: {error}. "
                    + (
                        "Changes to sensitive files are refused until then."
                        if repository.mode() == "strict"
                        else ""
                    )
                }
            )
        return not reason
    repository.remember(str(verdict.get("mode", "strict")))
    if verdict.get("blocked"):
        _deny(str(verdict["message"]))
        return False
    return True


def _notes(call: Json) -> Any:
    from gatehold.codeguard.notes import Notes

    settings = _load(os.path.join(_home(), ".gatehold", "hook.json"))
    folder = settings.get("windows") or os.path.join(_home(), ".gatehold", "data", "windows")
    return Notes(
        str(folder),
        str(call["session_id"]),
        str(call.get("transcript_path") or ""),
        str(settings.get("token", "")),
    )


def _holds() -> bool:
    """Whether a policy in force depends on the notes, as the server last said."""
    policies = _load(_state("chain.json")).get("policies", [])
    return any(
        one.get("mode") == "enforce" and one.get("action") in ("block", "require_approval")
        for one in policies
    )


def _before_sending(call: Json) -> bool:
    """Policies that look at what the agent read before. Whether the call may go on."""
    given = call["tool_input"]
    notes = _notes(call)
    try:
        notes.arrive()
        before = notes.all()
    except (OSError, ValueError, KeyError, TypeError):
        notes.lost, before = True, []
    repository = Repository(str(call["cwd"]), os.environ.get("CLAUDE_PROJECT_DIR"))
    body = {
        "repo": repository.info(),
        "session": _session(call),
        "cwd": os.path.realpath(str(call["cwd"])),
        "tool": call["tool_name"],
        "given": given,
        "window": notes.id,
        "before": before,
        "lost": notes.lost,
        "folder": notes.folder,
    }
    try:
        verdict = _post("calls", body)
    except UnreachableError:
        reason = _hold_alone(body)
        if reason:
            _deny(reason)
        return not reason
    path = _state("chain.json")
    kept = {"policies": verdict.get("policies", [])}
    if _load(path) != kept:
        _save(path, kept)
    if verdict.get("blocked"):
        _deny(str(verdict["message"]))
        return False
    return True


def _hold_alone(body: Json) -> str | None:
    """Without the server, by the policies that it sent last. Nobody can approve anything now."""
    if not _holds():
        return None
    from gatehold.codeguard import chain
    from gatehold.engine.analyze import default_analyzer
    from gatehold.policy.model import Policy, agent_names
    from gatehold.policy.window import Note, Seen

    policies = [
        Policy.model_validate(one) for one in _load(_state("chain.json")).get("policies", [])
    ]
    seen = Seen(tuple(Note(**{**one, "tags": tuple(one["tags"])}) for one in body["before"]),
                bool(body["lost"]))  # fmt: skip
    names = agent_names("claude-code", "claude-code", "")
    call = chain.as_call(default_analyzer(), body["tool"], body["given"], seen, names)
    ruling = chain.judge(policies, call)
    found = chain.objection(ruling, call)
    if chain.names_folder(body["given"], body["folder"]):
        found = chain.PROTECTED
    if found is None or found.rule.action < 1:
        return None
    if ruling.approval is None:
        return f"Gatehold blocked this: {found.why}. {found.rule.advice}"
    return (
        f"Gatehold blocked this: {found.why}. It needs a person's approval, which cannot be asked "
        "for now, because the Gatehold server cannot be reached. Tell the person."
    )


def _before_edit(call: Json) -> None:
    given = call["tool_input"]
    path = str(given.get("file_path") or given.get("notebook_path") or "")
    if not path:
        raise ValueError("no path")
    if not os.path.isabs(path):
        path = os.path.join(str(call["cwd"]), path)
    # A link is another name for the file that really changes.
    path = os.path.realpath(path)
    fallback = os.environ.get("CLAUDE_PROJECT_DIR") or str(call["cwd"])
    repository = Repository(os.path.dirname(path), fallback)
    before = _read(path)
    file: Json = {"path": path, "before": before}
    if "content" in given:
        file["after"] = str(given["content"])[:MAX_FILE]
    else:
        edits = given.get("edits")
        if not isinstance(edits, list):
            edits = [given]
        file["edits"] = [
            {
                "old": str(one.get("old_string", "") or "")[:MAX_FILE],
                "new": str(one.get("new_string", one.get("new_source", "")) or "")[:MAX_FILE],
                "everywhere": bool(one.get("replace_all", False)),
            }
            for one in edits
        ]
    body = {
        "repo": repository.info(),
        "capture_point": "C1",
        "stage": "proposed",
        "session": _session(call),
        "files": [file],
    }
    _before(call, "changes", body, repository, paths=[path])


def _differing(repository: Repository, base: str | None) -> list[str] | None:
    """Files that differ from the last commit, and new ones. With ``base``, also those that differ
    between the two commits."""
    found = repository.run(
        "status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames", timeout=3.0
    )
    if found is None:
        return None
    names = [entry[3:] for entry in found.decode("utf-8", "surrogateescape").split("\0") if entry]
    if base:
        more = repository.run("diff", "--name-only", "-z", "--no-renames", base, "HEAD")
        names += [n for n in (more or b"").decode("utf-8", "surrogateescape").split("\0") if n]
    return list(dict.fromkeys(names))


def _is_text(text: str | None) -> bool:
    return text is not None and "\0" not in text[:8_000]


def _call_file(call: Json) -> str:
    name = "".join(c for c in str(call.get("tool_use_id", "")) if c.isalnum() or c in "_-")
    return _state(os.path.join("calls", f"{name[:100]}.json"))


def _head(repository: Repository) -> str | None:
    """The last commit, if there is one. Read from git's files where they say it plainly."""
    if repository.git and repository.common:
        head = (_read(os.path.join(repository.git, "HEAD")) or "").strip()
        if head.startswith("ref: "):
            # Others are in packed-refs, or in a reftable.
            head = (_read(os.path.join(repository.common, head[5:])) or "").strip()
        if len(head) in (40, 64) and all(c in "0123456789abcdef" for c in head):
            return head
    found = repository.run("rev-parse", "--verify", "-q", "HEAD")
    return found.decode().strip() if found else None


def _before_command(call: Json) -> None:
    import time

    from gatehold.codeguard.commands import only_looks

    command, cwd = str(call["tool_input"].get("command", "")), str(call["cwd"])
    if not command.strip() or only_looks(command):
        return
    repository = Repository(cwd, os.environ.get("CLAUDE_PROJECT_DIR"))
    snapshot: dict[str, str] = {}
    size = 0
    started = time.time()
    if repository.git:
        for name in (_differing(repository, None) or [])[:MAX_SNAPSHOT_FILES]:
            text = _read(os.path.join(repository.root, name))
            if text is None or not _is_text(text) or size + len(text) > MAX_SNAPSHOT:
                continue
            snapshot[name] = text
            size += len(text)
    body = {
        "repo": repository.info(),
        "session": _session(call),
        "call_id": str(call.get("tool_use_id", "-"))[:200],
        "cwd": os.path.realpath(cwd),
        "command": command[:1_000_000],
        "snapshot": snapshot,
    }
    goes_on = _before(
        call, "commands", body, repository, paths=[], command=command, cwd=os.path.realpath(cwd)
    )
    if goes_on and repository.git:
        _prune(os.path.dirname(_call_file(call)), started)
        _save(
            _call_file(call),
            {"started": started, "head": _head(repository), "root": repository.root},
        )


def _prune(directory: str, now: float) -> None:
    """Commands that never finished."""
    try:
        for entry in os.scandir(directory):
            if entry.stat().st_mtime < now - 86_400:
                os.unlink(entry.path)
    except OSError:
        pass


def _committed(repository: Repository, base: str, names: list[str]) -> dict[str, str | None]:
    """The files as they are in a commit."""
    asked = [name for name in names if "\n" not in name]
    feed = "".join(f"{base}:{name}\n" for name in asked).encode("utf-8", "surrogateescape")
    answer = repository.run("cat-file", "--batch", feed=feed)
    found: dict[str, str | None] = {}
    at = 0
    for name in asked if answer is not None else []:
        assert answer is not None  # noqa: S101 (narrows the type)
        end = answer.index(b"\n", at)
        header = answer[at:end].rsplit(b" ", 2)
        at = end + 1
        if len(header) == 3 and header[1] == b"blob":
            size = int(header[2])
            found[name] = answer[at : at + min(size, MAX_FILE)].decode("utf-8", "replace")
            at += size + 1
        elif len(header) == 3 and header[1] in (b"tree", b"commit", b"tag"):
            at += int(header[2]) + 1
    return found


def _after_command(call: Json) -> str:
    """Tells the server what the command changed. Returns what the agent should know."""
    marker = _call_file(call)
    noted = _load(marker)
    if not noted:
        return ""
    with_head = noted.get("head")
    try:
        os.unlink(marker)
    except OSError:
        pass
    from gatehold.codeguard.commands import may_move_head

    repository = Repository(str(noted["root"]))
    head = _head(repository)
    moved = with_head and head and head != with_head
    # What git itself puts there when it changes branches was committed before.
    base = with_head if moved and not may_move_head(str(call["tool_input"]["command"])) else None
    files: list[Json] = []
    size = 0
    names = []
    for name in _differing(repository, base) or []:
        try:
            # Not the modification time, which a command can set.
            changed = os.lstat(os.path.join(repository.root, name)).st_ctime
        except OSError:
            changed = float("inf")  # deleted
        # File systems are not always as exact as the clock.
        if changed >= float(noted["started"]) - 2:
            names.append(name)
    names = names[:MAX_SNAPSHOT_FILES]
    old = _committed(repository, base or "HEAD", names) if head and names else {}
    for name in names:
        path = os.path.join(repository.root, name)
        after = None if os.path.islink(path) else _read(path)
        before = old.get(name)
        if (after is None and before is None) or not all(
            text is None or _is_text(text) for text in (before, after)
        ):
            continue
        size += len(after or "") + len(before or "")
        if size > MAX_SNAPSHOT:
            break
        files.append({"path": name, "committed": before, "after": after})
    if not files:
        return ""
    verdict = _post(
        "commands/done",
        {
            "repo": repository.info(),
            "session": _session(call),
            "call_id": str(call.get("tool_use_id", "-"))[:200],
            "files": files,
        },
    )
    return str(verdict.get("message", ""))


_OWN_READS = ("Read", "Grep", "WebFetch", "WebSearch", "Bash")
"""Tools whose answers are noted. Wrappers note those of MCP servers."""


def _note(call: Json, answer: Json, text: str, cut: bool) -> None:
    """Before the agent gets the answer: Claude Code waits for this."""
    notes = _notes(call)
    try:
        notes.arrive()
        tool, given = str(call["tool_name"]), call.get("tool_input") or {}
        if tool not in _OWN_READS or answer.get("nothing"):
            return
        tags, partial = answer.get("tags"), bool(answer.get("partial"))
        if tags is None:  # the server is away, or older
            from gatehold.codeguard.chain import learned
            from gatehold.engine.analyze import default_analyzer

            failed = "tool_response" not in call
            found = learned(default_analyzer(), tool, given, text, failed=failed)
            if found is None:
                return
            tags, partial = found
        notes.write(tool, given, tags, partial=partial or cut)
    except (OSError, ValueError, KeyError, TypeError) as error:
        if _holds():
            _stop(f"it could not note what the agent read ({type(error).__name__}), and a policy "
                  "depends on that. Is the disk full?")  # fmt: skip
        raise


class _StoppedError(Exception):
    pass


def _stop(why: str) -> None:
    """The agent does nothing more until a person says something."""
    _print({"continue": False, "stopReason": f"Gatehold stopped the agent: {why}"})
    raise _StoppedError


_NOT_READ = {"filePath", "originalFile", "type", "structuredPatch"}


def _texts(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [text for key, one in value.items() if key not in _NOT_READ for text in _texts(one)]
    if isinstance(value, list):
        return [text for one in value for text in _texts(one)]
    return []


def _after_reading(call: Json) -> str:
    """Looks for instructions in what the agent read. Returns a warning for it."""
    whole = "\n".join(_texts(call.get("tool_response", call.get("error"))))
    text = whole[:MAX_READING]
    own = call.get("tool_name") in _OWN_READS
    if len(text) < 16 and not own:
        _note(call, {}, text, False)
        return ""
    import socket

    from gatehold.codeguard.paths import located

    given = call.get("tool_input") or {}
    source = str(given.get("url") or given.get("command") or given.get("query") or "")
    if path := given.get("file_path"):
        repository = Repository(str(call["cwd"]), os.environ.get("CLAUDE_PROJECT_DIR"))
        source = located(str(path), repository.root, _home())
    body: Json = {
        "host": socket.gethostname(),
        "session": _session(call),
        "tool": str(call["tool_name"])[:200],
        "source": source[:4_000],
        "text": text,
    }
    if own:
        body |= {"given": given, "failed": "tool_response" not in call}
    answer: Json = {}
    try:
        answer = _post("readings", body)
    finally:
        _note(call, answer, text, len(whole) > len(text))
    return str(answer.get("message", ""))


def _note_mentions(call: Json, prompt: str) -> None:
    from gatehold.codeguard.notes import mentioned

    for name in list(mentioned(prompt))[:20]:
        path = os.path.join(str(call["cwd"]), os.path.expanduser(name))
        if (text := _read(path)) is not None:
            read = {
                **call,
                "tool_name": "Read",
                "tool_input": {"file_path": path},
                "tool_response": text,
            }
            try:
                _after_reading(read)
            except UnreachableError:
                pass  # noted all the same


def _session_starts(call: Json) -> None:
    notes = _notes(call)
    notes.arrive(fresh=call.get("source") in ("startup", "clear"))
    notes.tidy()


def _prompt(call: Json) -> None:
    import socket

    prompt = str(call.get("prompt", ""))[:200_000]
    if "@" in prompt:
        _note_mentions(call, prompt)
    if prompt.strip():
        body = {"host": socket.gethostname(), "session": _session(call), "prompt": prompt}
        _post("prompts", body, timeout=3.0)


def _after_turn(call: Json) -> None:
    """The agent is done for now, so the slower scanners can look at all of it."""
    try:
        _notes(call).arrive()  # what MCP servers returned meanwhile
    except (OSError, ValueError, KeyError, TypeError):
        pass  # it is tried again before anything is sent
    repository = Repository(str(call["cwd"]), os.environ.get("CLAUDE_PROJECT_DIR"))
    if repository.git:
        _scan_later(repository, _session(call), None)


def _scan_later(repository: Repository, session: Json | None, commit: str | None) -> None:
    from gatehold.codeguard.deep import later

    try:
        later(repository.root, session, commit)
    except OSError:
        pass  # the commit is checked all the same


def claude_code() -> int:
    call: Json = json.loads(sys.stdin.buffer.read())
    event = call.get("hook_event_name")
    if event == "Stop":
        _after_turn(call)
        return 0
    if event == "PreToolUse":
        tool = call.get("tool_name")
        if tool in ("Bash", "WebFetch", "WebSearch"):
            if _before_sending(call) and tool == "Bash":
                _before_command(call)
        else:
            _before_edit(call)
        return 0
    # What follows happened already. Nothing here may get in the agent's way.
    messages = []
    try:
        if event == "SessionStart":
            _session_starts(call)
        elif event == "UserPromptSubmit":
            _prompt(call)
        elif event in ("PostToolUse", "PostToolUseFailure"):
            if call.get("tool_name") == "Bash":
                messages.append(_after_command(call))
            messages.append(_after_reading(call))
    except _StoppedError:
        return 0
    except Exception as error:
        if os.environ.get("GATEHOLD_HOOK_DEBUG"):
            raise
        if not isinstance(error, UnreachableError):
            sys.stderr.write(f"gatehold-hook: {type(error).__name__}\n")
    _tell(str(event), "\n".join(filter(None, messages)))
    return 0


# --- git

_DIFF = ("--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/", "-M")


def _git_session() -> Json | None:
    """The agent that runs git, if one does. Claude Code says so to the programs it starts."""
    found = os.environ.get("CLAUDE_CODE_SESSION_ID")
    if not found and os.environ.get("CLAUDECODE") == "1":
        found = "unknown"
    return {"agent_name": "claude-code", "client_session": found[:200]} if found else None


def _say(message: str) -> None:
    sys.stderr.write(f"\n{message}\n\n")


def _leaks(
    repository: Repository, session: Json | None, diffs: dict[str, bytes]
) -> dict[str, list[Json]]:
    """What Gitleaks finds in what the diffs add, if it is there. By the same keys."""
    import hashlib

    from gatehold.codeguard import diff as read
    from gatehold.codeguard import engines

    program = engines.locate(engines.GITLEAKS, repository.root)
    if program is None:
        return {}
    kept = _load(_state("leaks.json"))
    # What people may wave through with a comment, agents may not.
    mark = b"agent" if session else b"person"
    digests = {key: hashlib.sha256(mark + one).hexdigest() for key, one in diffs.items()}
    new = {digest: diffs[key] for key, digest in digests.items() if digest not in kept}
    sources = []
    try:
        for digest, one in new.items():
            for file in read.parse(one[:MAX_DIFF].decode("utf-8", "replace")):
                source = engines.Source.of(file)
                source.path = f"{digest}/{source.path}"
                sources.append(source)
        found = engines.leaks(program, sources, allow_comments=session is None)
    except (engines.EngineError, OSError, KeyError, TypeError, ValueError) as error:
        why = str(error) if isinstance(error, engines.EngineError) else type(error).__name__
        _say(f"Gitleaks did not look at this: {why}. Gatehold checks it without.")
        return {}
    kept |= {digest: [] for digest in new}
    for leak in found:
        digest, _, path = str(leak["path"]).partition("/")
        kept[digest].append({"path": path, "line": leak["line_start"], "rule": leak["rule"]})
    if new:
        _save(_state("leaks.json"), dict(list(kept.items())[-KEPT_LEAKS:]))
    return {key: kept[digest] for key, digest in digests.items()}


def _check(
    repository: Repository,
    session: Json | None,
    stage: str,
    diff: bytes,
    commit: str | None = None,
    leaks: list[Json] | None = None,
) -> Json:
    if len(diff) > MAX_DIFF:
        raise UnreachableError("the change is too large for it")
    body: Json = {
        "repo": repository.info(),
        "capture_point": "C2",
        "stage": stage,
        "session": session,
        "diff": diff.decode("utf-8", "replace"),
        "leaks": (leaks or [])[:500],
    }
    if commit:
        body["commit_sha"] = commit
    verdict = _post("changes", body, timeout=20.0)
    repository.remember(str(verdict.get("mode", "strict")))
    return verdict


def _git_alone(repository: Repository, error: UnreachableError, names: bytes | None) -> int:
    """People are only told. For an agent the same holds as for its edits."""
    if _git_session():
        paths = [n for n in (names or b"").decode("utf-8", "surrogateescape").split("\0") if n]
        if reason := _judge_alone(repository, paths):
            _say(reason)
            return 1
    _say(f"Gatehold did not check this: {error}.")
    return 0


def _pre_commit(repository: Repository) -> int:
    diff = repository.run("diff", "--cached", *_DIFF, timeout=30.0)
    if not diff:
        return 0
    session = _git_session()
    leaks = _leaks(repository, session, {"": diff}).get("")
    try:
        verdict = _check(repository, session, "check", diff, leaks=leaks)
    except UnreachableError as error:
        names = repository.run("diff", "--cached", "--name-only", "-z", "--no-renames")
        return _git_alone(repository, error, names)
    if verdict.get("blocked"):
        _say(str(verdict["message"]))
        return 1
    return 0


def _commit_diff(repository: Repository, commit: str) -> bytes | None:
    """Nothing for a merge: what it brings in was committed elsewhere."""
    return repository.run(
        "diff-tree", "-p", "-r", "--root", "--no-commit-id", *_DIFF, commit, timeout=30.0
    )


def _post_commit(repository: Repository) -> int:
    """Also runs after ``git commit --no-verify``, so that no commit goes unseen."""
    head = _head(repository)
    if head and (diff := _commit_diff(repository, head)):
        session = _git_session()
        leaks = _leaks(repository, session, {"": diff}).get("")
        verdict = _check(repository, session, "done", diff, head, leaks)
        _scan_later(repository, session, head)
        if message := verdict.get("message"):
            _say(str(message))
    return 0


def _commit_msg(repository: Repository, arguments: list[str]) -> int:
    session = _git_session()
    wanted = repository.run("config", "--type=bool", "--get", "gatehold.trailer")
    if session and arguments and wanted and wanted.strip() == b"true":
        # Claude Code starts git in the repository, and git gives a path that starts there.
        path = os.path.join(repository.root, arguments[0])
        trailer = f"Gatehold-Session: {session['client_session']}"
        repository.run(
            "interpret-trailers", "--in-place", "--if-exists=addIfDifferent",
            "--trailer", trailer, path,
        )  # fmt: skip
    return 0


def _pre_push(repository: Repository, arguments: list[str]) -> int:
    remote = arguments[0] if arguments else ""
    session = _git_session()
    blocked = []
    for line in sys.stdin.buffer.read().decode("utf-8", "replace").splitlines():
        parts = line.split()
        if len(parts) != 4 or not parts[1].strip("0"):
            continue  # a branch is deleted
        known = []
        if parts[3].strip("0") and repository.run("cat-file", "-e", parts[3]) is not None:
            known.append(parts[3])
        listed = repository.run(
            "rev-list", "--no-merges", f"--max-count={MAX_COMMITS + 1}", parts[1],
            "--not", f"--remotes={remote}", *known, timeout=20.0,
        )  # fmt: skip
        commits = (listed or b"").decode().split()
        if len(commits) > MAX_COMMITS:
            _say(f"Gatehold looks at the newest {MAX_COMMITS} commits of {parts[0]} only.")
        diffs = {
            commit: diff
            for commit in commits[:MAX_COMMITS]
            if (diff := _commit_diff(repository, commit))
        }
        leaks = _leaks(repository, session, diffs)
        for commit, diff in diffs.items():
            try:
                verdict = _check(repository, session, "proposed", diff, commit, leaks.get(commit))
            except UnreachableError as error:
                names = repository.run(
                    "diff-tree", "-r", "--root", "--no-commit-id", "--name-only", "-z", commit
                )
                if _git_alone(repository, error, names):
                    return 1
                if "too large" in str(error):
                    continue
                return 0  # one message is enough
            if verdict.get("blocked"):
                blocked.append(f"{commit[:10]}: {verdict['message']}")
            elif verdict.get("message"):
                _say(f"{commit[:10]}: {verdict['message']}")
    if blocked:
        _say("\n".join(blocked))
    return 1 if blocked else 0


def git(name: str, arguments: list[str]) -> int:
    repository = Repository(os.getcwd())
    if name == "pre-commit":
        return _pre_commit(repository)
    if name == "commit-msg":
        return _commit_msg(repository, arguments)
    if name == "pre-push":
        return _pre_push(repository, arguments)
    if name == "post-commit":
        try:
            return _post_commit(repository)
        except UnreachableError:
            return 0  # said before the commit
    return 0


def main() -> int:
    arguments = sys.argv[1:]
    try:
        if arguments[:1] == ["claude-code"]:
            return claude_code()
        if arguments[:1] == ["git"] and len(arguments) > 1:
            return git(arguments[1], arguments[2:])
        sys.stderr.write("This is for hooks. To set them up, run: gatehold install --help\n")
        return 2
    except Exception as error:
        if os.environ.get("GATEHOLD_HOOK_DEBUG"):
            raise
        # A defect here must not look like permission. Claude Code blocks on 2, git on anything.
        sys.stderr.write(
            f"Gatehold could not check this ({type(error).__name__}). Tell the person. They can "
            "set the environment variable GATEHOLD_HOOK_DEBUG=1 to see why.\n"
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
