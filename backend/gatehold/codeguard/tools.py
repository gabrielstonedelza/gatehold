"""What is known of the tools that Claude Code has itself, and of where a ``git push`` goes.

``gatehold-hook`` uses this, so it only imports small parts of the standard library.
"""

import json
import os
import re
from collections.abc import Callable, Iterator
from typing import Any

SHELLS = ("Bash", "Monitor")
"""Their command says where it reaches."""
WEB = ("WebFetch", "WebSearch")
TELLS = (
    "Artifact", "CronCreate", "RemoteTrigger", "SendMessage", "SendToProject", "ShareSession",
)  # fmt: skip
"""They hand something to others: another session, another computer, or a page."""
QUIET = frozenset({
    "Agent", "AskUserQuestion", "BashOutput", "CronDelete", "CronList", "Edit", "EnterPlanMode",
    "EnterWorktree", "ExitPlanMode", "ExitWorktree", "Glob", "Grep", "KillBash", "KillShell", "LS",
    "LSP", "ListMcpResourcesTool", "MultiEdit", "NotebookEdit", "NotebookRead", "Read",
    "ScheduleWakeup", "Skill", "SlashCommand", "StructuredOutput", "Task", "TaskCreate", "TaskGet",
    "TaskList", "TaskOutput", "TaskStop", "TaskUpdate", "TodoRead", "TodoWrite", "ToolSearch",
    "Write",
})  # fmt: skip
"""Nothing leaves the computer through them, except to the model."""
BEGINS = ("Read", "Grep", "Bash", "Monitor")
"""What reads files. It is noted before it does, in case that nothing can be noted afterwards."""
_READS = ("Read", "Grep", "NotebookRead", "BashOutput", "TaskOutput", *SHELLS, *WEB)


def known(tool: str) -> bool:
    return tool in QUIET or tool in SHELLS or tool in WEB or tool in TELLS


def judged(tool: str, through_gatehold: bool) -> bool:
    """Whether a call can carry something outside, so that policies have to look at it."""
    return tool not in QUIET and not through_gatehold


def reads(tool: str, through_gatehold: bool) -> bool:
    """Whether the hook notes what it answers. Wrappers do that for the servers behind them."""
    return tool in _READS or not (known(tool) or through_gatehold)


def wrapped(tool: str, cwd: str, home: str, server: str) -> bool:
    """Whether a tool of an MCP server goes through Gatehold, which then judges its calls itself.
    ``server`` is Gatehold's address."""
    name = tool.split("__")[1] if tool.startswith("mcp__") and tool.count("__") >= 2 else ""
    if not name:
        return False
    for found, entry in _servers(cwd, home):
        if re.sub(r"[^\w-]", "_", found) != name:
            continue
        words = [str(entry.get("command", "")), *map(str, entry.get("args") or [])]
        if any(os.path.basename(word) == "gatehold" for word in words) and "wrap" in words:
            return True
        if any(re.search(r"(?:^|[\s/])gatehold(?:'|\")? wrap\s", word) for word in words):
            return True
        if server and str(entry.get("url", "")).startswith(f"{server.rstrip('/')}/mcp/"):
            return True
    return False


def _servers(cwd: str, home: str) -> Iterator[tuple[str, dict[str, Any]]]:
    at = cwd
    while True:
        yield from _entries(_load(os.path.join(at, ".mcp.json")))
        above = os.path.dirname(at)
        if above == at:
            break
        at = above
    own = _load(os.path.join(home, ".claude.json"))
    yield from _entries(own)
    projects = own.get("projects")
    for path, project in projects.items() if isinstance(projects, dict) else ():
        if isinstance(project, dict) and (cwd == path or cwd.startswith(path.rstrip("/") + "/")):
            yield from _entries(project)


def _entries(content: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    servers = content.get("mcpServers")
    if isinstance(servers, dict):
        yield from ((name, one) for name, one in servers.items() if isinstance(one, dict))


def _load(path: str) -> dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as file:
            found = json.load(file)
        return found if isinstance(found, dict) else {}
    except (OSError, ValueError):
        return {}


# --- Pushing

_NAME = r"(?:[ \t]+((?!-)[\w./-]+))?"
_PLAIN = re.compile(rf"[ \t]*git[ \t]+push{_NAME}{_NAME}[ \t]*", re.ASCII)
_LEADS_ELSEWHERE = re.compile(
    r"^(?:core\.sshcommand|core\.gitproxy|push\.recursesubmodules|push\.default"
    r"|remote\..*\.(?:push|mirror|receivepack|vcs|proxy)|http\..*sslverify|lfs\.)",
    re.IGNORECASE,
)
"""Settings with which a plain push does more, or goes through somebody else."""
_HARMLESS_VALUES = {
    "push.default": ("simple", "current", "upstream", "nothing"),
    "push.recursesubmodules": ("no", "check"),
}
_SIDE_DOORS = ("GIT_SSH", "GIT_SSH_COMMAND", "GIT_PROXY_COMMAND", "GIT_CONFIG_COUNT",
               "GIT_CONFIG_PARAMETERS", "GIT_CONFIG", "GIT_CONFIG_GLOBAL", "GIT_DIR",
               "GIT_WORK_TREE", "GIT_EXEC_PATH")  # fmt: skip

type Git = Callable[..., bytes | None]


def push_to(command: str, git: Git) -> dict[str, Any] | None:
    """Where a plain ``git push`` goes, worked out as git does it. Nothing if that is not certain:
    then it counts as a send."""
    plain = _PLAIN.fullmatch(command)
    if plain is None or any(name in os.environ for name in _SIDE_DOORS):
        return None
    settings = _settings(git)
    if settings is None or _more_than_plain(settings):
        return None
    head = _text(git("symbolic-ref", "--quiet", "--short", "HEAD"))
    remote = plain[1] or _remote(settings, head)
    if remote is None or f"remote.{remote}.url" not in settings:
        return None  # an address, or a folder
    addresses = _text(git("remote", "get-url", "--push", "--all", remote)).split()
    commit = _text(git("rev-parse", "--verify", "--quiet", f"{plain[2] or 'HEAD'}^{{commit}}"))
    if not addresses or not commit or "\n" in commit:
        return None
    changed = git("log", "--name-only", "--format=", "-z", commit, "--not", f"--remotes={remote}")
    if changed is None:
        return None
    from gatehold.engine.repositories import RUNS

    names = changed.decode("utf-8", "replace").replace("\n", "\0").split("\0")
    return {
        "addresses": [address[:200] for address in addresses[:20]],
        "commits": [commit],
        "runs": any(RUNS.search(name) for name in names),
    }


def _text(output: bytes | None) -> str:
    return (output or b"").decode("utf-8", "replace").strip()


def _settings(git: Git) -> dict[str, str] | None:
    listed = git("config", "--list", "-z", "--includes")
    if listed is None:
        return None
    found = {}
    for entry in listed.decode("utf-8", "replace").split("\0"):
        name, _, value = entry.partition("\n")
        # Section and key are the same in any case, what is in between is not.
        first, _, rest = name.partition(".")
        middle, _, last = rest.rpartition(".")
        found[".".join(filter(None, (first.lower(), middle, last.lower())))] = value
    return found


def _more_than_plain(settings: dict[str, str]) -> bool:
    return any(
        _LEADS_ELSEWHERE.match(name) and value not in _HARMLESS_VALUES.get(name, ())
        for name, value in settings.items()
    )


def _remote(settings: dict[str, str], branch: str) -> str | None:
    for name in (f"branch.{branch}.pushremote", "remote.pushdefault", f"branch.{branch}.remote"):
        if name in settings:
            return settings[name]
    remotes = [
        name[len("remote.") : -len(".url")]
        for name in settings
        if name.startswith("remote.") and name.endswith(".url")
    ]
    if "origin" in remotes:
        return "origin"
    return remotes[0] if len(remotes) == 1 else None
