"""Puts ``gatehold-hook`` where Claude Code and git run it, and takes it away again. What others
put there stays: other hooks keep running, after Gatehold's."""

import json
import os
import re
import shlex
import shutil
import subprocess
import sysconfig
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, Literal

from gatehold.config import Settings

type Scope = Literal["user", "project", "managed"]
type Json = dict[str, Any]

FAILS_CLOSED_SINCE = (2, 1, 295)
"""The first Claude Code that can block a call whose hook runs out of time."""
GIT_HOOKS = ("pre-commit", "commit-msg", "post-commit", "pre-push")
OTHER_GIT_HOOKS = (
    "applypatch-msg", "pre-applypatch", "post-applypatch", "pre-merge-commit",
    "prepare-commit-msg", "pre-rebase", "post-checkout", "post-merge", "post-rewrite",
    "pre-auto-gc", "pre-receive", "update", "post-receive", "post-update",
    "reference-transaction", "sendemail-validate", "post-index-change",
)  # fmt: skip
"""A common directory for hooks takes the place of each repository's own, so it has to call all of
them. Without push-to-checkout, which changes what git does by being there."""
NEXT = ".before-gatehold"
_MARK = "Gatehold Code Guard"
_BEGIN, _END = f"# >>> {_MARK}", f"# <<< {_MARK}"
_MANAGED = {
    "darwin": Path("/Library/Application Support/ClaudeCode/managed-settings.json"),
    "linux": Path("/etc/claude-code/managed-settings.json"),
}


class InstallError(Exception):
    """With what to do about it, for people."""


def program() -> Path:
    found = Path(sysconfig.get_path("scripts")) / "gatehold-hook"
    if found.exists():
        return found
    elsewhere = shutil.which("gatehold-hook")
    if elsewhere is None:
        raise InstallError("gatehold-hook is missing. Install Gatehold again.")
    return Path(elsewhere)


def _write(path: Path, text: str, mode: int) -> None:
    """In one step, so that nothing ever reads half of it. Through links, which stay."""
    path = path.resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}")
    temporary.touch(mode=0o600)
    temporary.write_text(text)
    temporary.chmod(mode)
    temporary.replace(path)


def connect(settings: Settings) -> Path:
    """Writes down where the server is, in a form that the hook reads quickly."""
    certificate = settings.server_certificate
    if certificate is None and settings.tls_cert and settings.tls_cert.exists():
        certificate = settings.tls_cert
    content = {
        "url": settings.local_url,
        "token": settings.load_ingest_token(),
        "enrollment": (
            settings.enrollment_token.get_secret_value() if settings.enrollment_token else None
        ),
        "certificate": str(certificate.expanduser().resolve()) if certificate else None,
        "windows": str(settings.windows_dir),
        "agents": settings.known_agents,
        "state": True,  # from now on, what the hook knows of the policies is there
    }
    state = Path.home() / ".gatehold" / "hooks"
    if not (state / "chain.json").exists():
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        _write(state / "chain.json", '{"policies": []}', 0o600)
        _write(state / "chain", "none\n", 0o600)
    path = Path.home() / ".gatehold" / "hook.json"
    path.parent.mkdir(mode=0o700, exist_ok=True)
    _write(path, json.dumps({k: v for k, v in content.items() if v}, indent=2) + "\n", 0o600)
    return path


# --- Scanners

SCANNERS = {
    "semgrep": ("mistakes in code", "https://semgrep.dev/docs/getting-started/quickstart"),
    "osv-scanner": ("packages with known vulnerabilities", "https://google.github.io/osv-scanner/"),
    "gitleaks": ("more kinds of credentials", "https://github.com/gitleaks/gitleaks"),
}
"""What each adds, and where to get it."""


def scanners() -> list[str]:
    """Which of the optional ones are here, for people."""
    from gatehold.codeguard.deep import installed

    there = installed()
    lines = []
    for name, (finds, address) in SCANNERS.items():
        if name in there:
            lines.append(f"{name} {there[name]['version'] or ''}".strip() + f": finds {finds}.")
        else:
            lines.append(f"{name} is not installed. It would find {finds}: {address}")
    return lines


# --- Claude Code


def settings_file(scope: Scope, platform: str, directory: Path) -> Path:
    if scope == "user":
        return Path.home() / ".claude" / "settings.json"
    if scope == "project":
        # Not settings.json, which is shared: the program is somewhere else on every computer.
        return directory / ".claude" / "settings.local.json"
    if platform not in _MANAGED:
        raise InstallError("Managed settings are only supported on macOS and Linux.")
    return _MANAGED[platform]


def claude_version() -> tuple[int, ...] | None:
    claude = shutil.which("claude")
    if claude is None:
        return None
    try:
        done = subprocess.run(  # noqa: S603
            [claude, "--version"], capture_output=True, text=True, timeout=15, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    found = re.match(r"(\d+)\.(\d+)\.(\d+)", done.stdout)
    return tuple(map(int, found.groups())) if found else None


SETTINGS = 2
"""Grows with each change of what follows, so that the console can tell who has to install again."""
_CHECKED = "Write|Edit|MultiEdit|NotebookEdit|Bash|Monitor|WebFetch|WebSearch"
"""Always checked before they run."""
_READ = "Read|Grep|WebFetch|WebSearch|mcp__.*"


def _others(but: str, quiet: Iterable[str]) -> str:
    """Matches every tool but these: also those that do not exist yet."""
    return f"^(?!(?:{but}|{'|'.join(sorted(quiet))})$)"


def _entries(file: Path, *, fails_closed: bool) -> dict[str, list[Json]]:
    from gatehold.codeguard.tools import QUIET

    hook = shlex.quote(str(program()))
    run = f"{hook} claude-code --settings {SETTINGS}"
    missing = shlex.quote(
        "The Gatehold hook program is missing, so nothing checks this change. Tell the person to "
        f"install Gatehold again, or to remove its hooks from {file}."
    )
    refuse = f"{{ [ -x {hook} ] || echo {missing} >&2; exit 2; }}"
    # Claude Code takes most failures of a hook for permission, but not this exit code.
    strict: Json = {"type": "command", "command": f"{run} || {refuse}", "timeout": 20}
    if fails_closed:
        strict["onFailure"] = "block"
    relaxed: Json = {"type": "command", "command": f"{run} || true", "timeout": 20}
    # Only needed for policies that look back. The hook writes down whether there are any, so that
    # without them this costs no more than a small shell. If that was taken away, there may be some.
    state = 'm=; read -r m <"$HOME/.gatehold/hooks/chain"'
    gate = f'{{ {state}; }} 2>/dev/null; [ "$m" = none ] || '
    if_watched: Json = {
        "type": "command",
        "command": f'{gate}{run} || [ "$m" = watch ] || {refuse}',
        "timeout": 20,
    }
    afterwards: Json = {**relaxed, "command": f"{gate}{run} || true"}
    quiet = QUIET - {"Read", "Grep"}
    answers = {"Read", "Grep", "BashOutput", "TaskOutput", "NotebookRead", "Skill", "SlashCommand"}
    reads = {"matcher": f"^({_READ})$", "hooks": [relaxed]}
    shell = {"matcher": "Bash", "hooks": [relaxed]}
    return {
        "PreToolUse": [
            {"matcher": _CHECKED, "hooks": [strict]},
            {"matcher": _others(_CHECKED, quiet), "hooks": [if_watched]},
        ],
        "PostToolUse": [
            shell,
            reads,
            {"matcher": _others(f"Bash|{_READ}", QUIET - answers), "hooks": [afterwards]},
        ],
        "PostToolUseFailure": [
            shell,
            {"matcher": _others("Bash", QUIET - answers), "hooks": [afterwards]},
        ],
        "SessionStart": [{"hooks": [relaxed]}],
        "UserPromptSubmit": [{"hooks": [relaxed]}],
        "Stop": [{"hooks": [relaxed]}],
    }


def _is_ours(hook: Any) -> bool:
    return isinstance(hook, dict) and "gatehold-hook" in str(hook.get("command", ""))


def _without_ours(hooks: Json) -> Json:
    kept: Json = {}
    for event, groups in hooks.items():
        if not isinstance(groups, list):
            kept[event] = groups
            continue
        left = []
        for group in groups:
            inner = group.get("hooks") if isinstance(group, dict) else None
            if not isinstance(inner, list) or not any(map(_is_ours, inner)):
                left.append(group)
            elif others := [hook for hook in inner if not _is_ours(hook)]:
                left.append({**group, "hooks": others})
        if left:
            kept[event] = left
    return kept


def _load(file: Path) -> Json:
    try:
        text = file.read_text()
    except FileNotFoundError:
        return {}
    try:
        found = json.loads(text) if text.strip() else {}
    except ValueError:
        found = None
    if not isinstance(found, dict) or not isinstance(found.get("hooks", {}), dict):
        raise InstallError(f"{file} cannot be read as settings. Correct it, then try again.")
    return found


def _change(file: Path, change: Callable[[Json], Json]) -> bool:
    """Whether there was anything to change."""
    content = _load(file)
    hooks = change(content.get("hooks", {}))
    changed = {**content, "hooks": hooks}
    if not hooks:
        del changed["hooks"]
    if changed == content:
        return False
    mode = 0o600
    if file.exists():
        mode = file.stat().st_mode & 0o777
        backup = file.with_name(f"{file.name}{NEXT}")
        if not backup.exists():
            shutil.copy2(file, backup)
    _write(file, json.dumps(changed, indent=2, ensure_ascii=False) + "\n", mode)
    return True


def install_claude_code(file: Path, version: tuple[int, ...] | None) -> list[str]:
    """Returns what people should know."""
    entries = _entries(file, fails_closed=version is not None and version >= FAILS_CLOSED_SINCE)

    def add(hooks: Json) -> Json:
        others = _without_ours(hooks)
        for event, groups in entries.items():
            others[event] = [*others.get(event, []), *groups]
        return others

    _change(file, add)
    notes = []
    if version is None:
        notes.append("Claude Code was not found here. Its hooks work once it is installed.")
    elif version < FAILS_CLOSED_SINCE:
        wanted = ".".join(map(str, FAILS_CLOSED_SINCE))
        notes.append(
            f"Claude Code {'.'.join(map(str, version))} lets a change through if its check takes "
            f"more than 20 seconds. Update it to {wanted} or later, then run this again."
        )
    if _load(file).get("disableAllHooks"):
        notes.append(f"{file} has disableAllHooks, so none of this runs. Remove that.")
    return notes


def uninstall_claude_code(file: Path) -> bool:
    return _change(file, _without_ours) if file.exists() else False


# --- git


def _git(directory: Path, *arguments: str) -> str | None:
    """What git says, or None if it fails."""
    done = subprocess.run(  # noqa: S603
        ["git", *arguments],  # noqa: S607
        cwd=directory,
        capture_output=True,
        text=True,
        check=False,
    )
    return done.stdout.strip() if done.returncode == 0 else None


def _common() -> Path:
    return Path.home() / ".gatehold" / "git-hooks"


def _script(name: str, *, common: bool) -> str:
    """Runs Gatehold's hook, then the one that would run without it."""
    hook = shlex.quote(str(program()))
    lines = ["#!/bin/sh", f"# {_MARK}. To remove it, run: gatehold uninstall git"]
    if name in GIT_HOOKS:
        failed = "exit 1" if name in ("pre-commit", "pre-push") else ":"
        lines += [
            f"hook={hook}",
            'if [ ! -x "$hook" ]; then',
            '  echo "The Gatehold hook program is missing. Install Gatehold again,"'
            ' "or delete $0." >&2',
            f"  {failed}",
            "elif true; then",
        ]
        if name == "pre-push":
            lines += [
                "  input=$(cat)",
                f'  printf "%s\\n" "$input" | "$hook" git {name} "$@" || {failed}',
            ]
        else:
            lines.append(f'  "$hook" git {name} "$@" </dev/null || {failed}')
        lines.append("fi")
    if common:
        lines.append(f'next="$(git rev-parse --git-common-dir)/hooks/{name}"')
    else:
        lines += [
            # The pre-commit framework renames this file and calls it. It then is the next hook,
            # and calling it from here would never end.
            f'case "$0" in */{name}|{name}) ;; *) exit 0 ;; esac',
            f'next="$(dirname "$0")/{name}{NEXT}"',
        ]
    lines.append('[ -x "$next" ] || exit 0')
    if name == "pre-push":
        lines += ['[ -n "$input" ] || exec "$next" "$@" </dev/null']
        lines.append('printf "%s\\n" "$input" | "$next" "$@"')
    else:
        lines.append('exec "$next" "$@"')
    return "\n".join(lines) + "\n"


def _block(name: str) -> str:
    """For a script that is shared with people who may not have Gatehold."""
    lines = [_BEGIN, "if command -v gatehold-hook >/dev/null 2>&1; then"]
    if name == "pre-push":
        lines += [
            "  gatehold_input=$(cat)",
            '  printf "%s\\n" "$gatehold_input" | gatehold-hook git pre-push "$@" || exit 1',
            "  exec <<GATEHOLD_INPUT",
            "$gatehold_input",
            "GATEHOLD_INPUT",
        ]
    else:
        failed = "exit 1" if name == "pre-commit" else "true"
        lines.append(f'  gatehold-hook git {name} "$@" </dev/null || {failed}')
    return "\n".join([*lines, "fi", _END]) + "\n"


def _without_block(text: str) -> str:
    return re.sub(
        rf"^{re.escape(_BEGIN)}$.*?^{re.escape(_END)}$\n?", "", text, flags=re.DOTALL | re.MULTILINE
    )


_SHELL = re.compile(r"#!\s*(?:/usr/bin/env\s+)?(?:/\S*/)?(?:ba|da|z|k)?sh\b")


def _share(file: Path, name: str) -> None:
    text = _without_block(file.read_text()) if file.exists() else "#!/bin/sh\n"
    first, _, rest = text.partition("\n")
    if first.startswith("#!"):
        if not _SHELL.match(first):
            raise InstallError(
                f"{file} is not a shell script. Make it call: gatehold-hook git {name}"
            )
        text = f"{first}\n{_block(name)}{rest}"
    else:
        text = _block(name) + text  # Husky runs such files with sh
    _write(file, text, (file.stat().st_mode & 0o777) | 0o100 if file.exists() else 0o755)


_LEFTHOOK = ("lefthook.yml", "lefthook.yaml", ".lefthook.yml", ".lefthook.yaml", "lefthook.toml")


def _lefthook_config() -> str:
    lines = [f"# {_MARK}. To remove it, run: gatehold uninstall git"]
    given = {"commit-msg": " {1}", "pre-push": " {1} {2}"}
    for name in GIT_HOOKS:
        lines += [f"{name}:", "  commands:", "    gatehold:"]
        lines.append(f"      run: gatehold-hook git {name}{given.get(name, '')}")
        if name == "pre-push":
            lines.append("      use_stdin: true")
    return "\n".join(lines) + "\n"


class _Place:
    """Where the hooks of a repository belong."""

    def __init__(self, directory: Path) -> None:
        top = _git(directory, "rev-parse", "--show-toplevel")
        shared = _git(directory, "rev-parse", "--path-format=absolute", "--git-common-dir")
        if top is None or shared is None:
            raise InstallError(f"{directory} is not in a git repository.")
        self.top = Path(top)
        own = Path(shared) / "hooks"
        chosen = _git(directory, "config", "--get", "core.hooksPath")
        self.hooks = (self.top / Path(chosen).expanduser()) if chosen else own
        self.common = self.hooks.resolve() == _common().resolve()
        if self.common:
            self.hooks = own
        # Husky makes this directory anew whenever packages are installed. Its scripts are above.
        if self.hooks.name == "_" and self.hooks.parent.name == ".husky":
            self.hooks = self.hooks.parent
        self.versioned = self.hooks.resolve().is_relative_to(
            self.top.resolve()
        ) and not self.hooks.resolve().is_relative_to(Path(shared).resolve())
        self.lefthook = any((self.top / name).exists() for name in _LEFTHOOK)


def install_git(directory: Path, *, trailer: bool = False) -> list[str]:
    place = _Place(directory)
    notes = []
    if trailer:
        _git(directory, "config", "gatehold.trailer", "true")
    if place.lefthook and not place.versioned:
        local = place.top / "lefthook-local.yml"
        if local.exists() and _MARK not in local.read_text():
            raise InstallError(
                f"{local} exists. Add this to it, then run lefthook install:\n\n"
                f"{_lefthook_config()}"
            )
        _write(local, _lefthook_config(), 0o644)
        return [f"Wrote {local}. Now run: lefthook install"]
    if place.versioned:
        for name in GIT_HOOKS:
            _share(place.hooks / name, name)
        return [
            f"Added to the hooks in {place.hooks}, which are part of the repository. They do "
            "nothing for people without Gatehold. Commit them if you want to share them."
        ]
    for name in GIT_HOOKS:
        file = place.hooks / name
        if file.exists() and _MARK not in file.read_text(errors="replace"):
            file.replace(file.with_name(name + NEXT))
            notes.append(f"Your own {name} hook still runs, after Gatehold's.")
        _write(file, _script(name, common=False), 0o755)
    if place.common:
        notes.append("Gatehold's hooks for all repositories are there too, and were enough.")
    return [f"Wrote the hooks in {place.hooks}.", *notes]


def uninstall_git(directory: Path) -> bool:
    place = _Place(directory)
    found = False
    _git(directory, "config", "--unset", "gatehold.trailer")
    local = place.top / "lefthook-local.yml"
    if local.exists() and local.read_text() == _lefthook_config():
        local.unlink()
        found = True
    for name in GIT_HOOKS:
        file = place.hooks / name
        text = file.read_text(errors="replace") if file.exists() else ""
        if _BEGIN in text:
            left = _without_block(text)
            if left.strip() in ("", "#!/bin/sh"):
                file.unlink()
            else:
                _write(file, left, file.stat().st_mode & 0o777)
            found = True
        elif _MARK in text:
            file.unlink()
            before = file.with_name(name + NEXT)
            if before.exists():
                before.replace(file)
            found = True
    return found


def install_git_everywhere(*, trailer: bool = False) -> list[str]:
    directory, home = _common(), Path.home()
    chosen = _git(home, "config", "--global", "--get", "core.hooksPath")
    if chosen and Path(chosen).expanduser().resolve() != directory.resolve():
        raise InstallError(
            f"git already uses hooks in {chosen} for all repositories. Install Gatehold's in "
            "each repository instead: gatehold install git"
        )
    for name in (*GIT_HOOKS, *OTHER_GIT_HOOKS):
        _write(directory / name, _script(name, common=True), 0o755)
    if _git(home, "config", "--global", "core.hooksPath", str(directory)) is None:
        raise InstallError("git could not save core.hooksPath in its global settings.")
    if trailer:
        _git(home, "config", "--global", "gatehold.trailer", "true")
    return [
        f"Wrote the hooks in {directory}, and set core.hooksPath for all repositories. Their own "
        "hooks still run, after Gatehold's.",
        "A repository with a core.hooksPath of its own, as with Husky, does not use these. Run "
        "gatehold install git in it.",
        "The pre-commit framework refuses to install while core.hooksPath is set.",
    ]


def uninstall_git_everywhere() -> bool:
    directory, home = _common(), Path.home()
    chosen = _git(home, "config", "--global", "--get", "core.hooksPath")
    found = bool(chosen) and Path(str(chosen)).expanduser().resolve() == directory.resolve()
    if found:
        _git(home, "config", "--global", "--unset", "core.hooksPath")
    _git(home, "config", "--global", "--unset", "gatehold.trailer")
    for name in (*GIT_HOOKS, *OTHER_GIT_HOOKS):
        (directory / name).unlink(missing_ok=True)
    return found
