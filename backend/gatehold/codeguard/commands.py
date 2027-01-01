"""Shell commands that get around checks, change protected files, or run unseen scripts.

A shell can do the same thing in endless ways, and this only knows the usual ones. What a command
did to files is therefore looked at again afterwards, and when it is committed.
"""

import re
import shlex
from collections.abc import Iterator

from gatehold.codeguard.paths import located, plain
from gatehold.codeguard.rules import RULES, Found, check_path

LONGEST = 50_000
_OPERATOR = re.compile(r"[;&|\n()<>]+")
_HEREDOC = re.compile(r"(?<!<)<<-?[ \t]*(['\"]?)([\w.-]+)\1(?!<)")
_ASSIGNED = re.compile(r"([A-Za-z_]\w*)\+?=(.*)", re.DOTALL)
_VARIABLE = re.compile(r"\$(?:(\w+)|\{(\w+)\})")
_INNER = re.compile(r"\$\(([^()]{1,4000})\)|`([^`]{1,4000})`|[<>]\(([^()]{1,4000})\)")

_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
_INTERPRETERS = {
    *_SHELLS,
    "python",
    "python3",
    "node",
    "perl",
    "ruby",
    "php",
    "deno",
    "bun",
    "osascript",
}
_WRAPPERS = {
    "sudo", "doas", "nohup", "time", "env", "command", "exec", "nice", "builtin", "then", "do",
    "else", "if", "while", "until", "!", "{", "xargs", "timeout", "stdbuf", "setsid", "caffeinate",
    "export", "declare", "typeset", "local", "readonly",
}  # fmt: skip
_TAKES_VALUE = {
    "sudo": {"-u", "-g", "-C", "-h", "-p", "-U"},
    "env": {"-u", "-C", "-S"},
    "nice": {"-n"},
    "xargs": {"-I", "-n", "-P", "-L", "-d", "-a", "-E", "-s"},
    "timeout": {"-s", "-k"},
}
_FETCHES = {"curl", "wget", "fetch", "http", "https", "aria2c"}


class _Run:
    """One program as it would run."""

    __slots__ = ("arguments", "name", "piped_from", "settings", "writes")

    def __init__(
        self, name: str, arguments: list[str], settings: dict[str, str], writes: list[str]
    ) -> None:
        self.name = name
        self.arguments = arguments
        self.settings = settings
        """Environment variables that are set for it."""
        self.writes = writes
        """Files that its output goes to."""
        self.piped_from: _Run | None = None


def _name(path: str) -> str:
    return path.rstrip("/").rpartition("/")[2] or path


def _without_heredocs(text: str) -> tuple[str, list[str]]:
    """The text of a here-document is not a command, unless a shell reads it."""
    lines = text.split("\n")
    kept: list[str] = []
    scripts: list[str] = []
    at = 0
    while at < len(lines):
        line = lines[at]
        kept.append(line)
        at += 1
        for match in _HEREDOC.finditer(line):
            body = []
            while at < len(lines) and lines[at].strip("\t ") != match[2]:
                body.append(lines[at])
                at += 1
            at += 1
            before = re.split(r"[;&|(]", line[: match.start()])[-1].split()
            after = line[match.end() :]
            if any(_name(word) in _SHELLS for word in before) or re.search(
                r"\|\s*(?:\S*/)?(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh)\b", after
            ):
                scripts.append("\n".join(body))
    return "\n".join(kept), scripts


def _tokens(text: str) -> list[str]:
    lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|\n()<>")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        return list(lexer)
    except ValueError:  # unbalanced quotes
        return re.findall(r"[;&|\n()<>]+|[^\s;&|()<>]+", text)


class _Reader:
    """Follows a command line far enough to know the programs, where they run, and what they
    write to."""

    def __init__(self, cwd: str, home: str | None) -> None:
        self.cwd = cwd
        self.known = {"HOME": home or "~", "PWD": cwd}

    def expand(self, word: str) -> str:
        return _VARIABLE.sub(lambda m: self.known.get(m[1] or m[2], m[0]), word)

    def path(self, word: str) -> str:
        word = self.expand(word)
        return word if word.startswith(("/", "~")) else f"{self.cwd}/{word}"

    def read(self, text: str, depth: int = 4) -> Iterator[_Run]:
        text, scripts = _without_heredocs(text.replace("\\\n", " "))
        for script in scripts:
            if depth:
                yield from self.read(script, depth - 1)
        inner = [next(filter(None, m.groups())) for m in _INNER.finditer(text)]
        # Keeps what stood there recognizable: a program that a shell is given to run.
        text = _INNER.sub(lambda m: " __FETCHED__ " if _is_fetch(m[0]) else " __INNER__ ", text)
        words: list[str] = []
        writes: list[str] = []
        before: _Run | None = None
        tokens = _tokens(text)
        at = 0
        while at <= len(tokens):
            token = tokens[at] if at < len(tokens) else "\n"
            at += 1
            if not _OPERATOR.fullmatch(token):
                words.append(token)
                continue
            if ">" in token and at < len(tokens):
                target = tokens[at]
                if not _OPERATOR.fullmatch(target):
                    at += 1
                    if words and words[-1].isdigit():
                        words.pop()
                    if not (token.endswith("&") or target.startswith("&")):
                        writes.append(self.path(target))
                continue
            if set(token) <= {"<"}:
                continue
            run = self._run(words, writes)
            words, writes = [], []
            if run is not None:
                run.piped_from = before
                yield run
                if depth:
                    yield from self._within(run, depth)
            before = run if token.strip() in ("|", "|&") else None
        for part in inner:
            if depth:
                yield from self.read(part, depth - 1)

    def _run(self, words: list[str], writes: list[str]) -> _Run | None:
        settings: dict[str, str] = {}
        rest = list(words)
        while rest:
            name = _name(rest[0])
            if match := _ASSIGNED.fullmatch(rest[0]):
                settings[match[1]] = self.expand(match[2])
                rest.pop(0)
            elif name in _WRAPPERS:
                rest.pop(0)
                valued = _TAKES_VALUE.get(name, set())
                while rest and rest[0].startswith("-"):
                    if rest.pop(0) in valued and rest:
                        rest.pop(0)
                if name == "timeout" and rest:
                    rest.pop(0)
            else:
                break
        if not rest:
            self.known.update(settings)
            return _Run("", [], settings, writes) if settings or writes else None
        run = _Run(
            _name(self.expand(rest[0])),
            [self.expand(word) for word in rest[1:]],
            settings,
            writes,
        )
        if run.name == "cd" and run.arguments:
            self.cwd = plain(self.path(run.arguments[-1]))
        return run

    def _within(self, run: _Run, depth: int) -> Iterator[_Run]:
        """Scripts that are an argument of the program."""
        script = None
        if run.name in _SHELLS:
            for i, word in enumerate(run.arguments[:-1]):
                if re.fullmatch(r"-[a-z]*c", word):
                    script = run.arguments[i + 1]
                    break
        elif run.name == "eval":
            script = " ".join(run.arguments)
        if script:
            yield from self.read(script, depth - 1)


def _is_fetch(text: str) -> bool:
    return re.search(r"(?:^|[\s(`/])(?:curl|wget|fetch)\s", text) is not None


# --- Getting around checks

_GIT_VALUES = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"}
_HOOK_SWITCHES = {
    "HUSKY": {"0"},
    "HUSKY_SKIP_HOOKS": None,
    "LEFTHOOK": {"0", "false"},
    "LEFTHOOK_EXCLUDE": None,
    "SKIP": None,
    "PRE_COMMIT_ALLOW_NO_CONFIG": None,
    "GIT_CONFIG_PARAMETERS": None,
    "GIT_CONFIG_COUNT": None,
    "GIT_CONFIG_GLOBAL": None,
    "GIT_CONFIG_SYSTEM": None,
    "GIT_CONFIG_NOSYSTEM": None,
}
"""Variables that keep git hooks from running. None: whatever the value."""
_WITH_HOOKS = {"commit", "push", "merge", "am", "rebase", "cherry-pick", "revert", "pull"}


_HIDES_AGENT = re.compile(
    r"\b(?:unset|env|export)\b[^\n;&|]*\bCLAUDE(?:CODE|_CODE_SESSION_ID)\b"
    r"|\benv\s+(?:-i|-|--ignore-environment)\s[^\n;&|]*\bgit\b"
)


def _bypass(run: _Run) -> str | None:
    for name, value in run.settings.items():
        if name in _HOOK_SWITCHES:
            values = _HOOK_SWITCHES[name]
            # ``SKIP=1 make`` is not about git hooks.
            if (values is None or value.lower() in values) and (
                name != "SKIP" or run.name in ("git", "pre-commit", "")
            ):
                return f"{name} keeps git hooks from running"
        if name.startswith(("GATEHOLD_", "CLAUDE_CODE_", "CLAUDECODE")) and run.name in (
            "git",
            "claude",
        ):
            return f"{name} changes how the agent is checked"
    if run.name == "git":
        return _git_bypass(run.arguments)
    if run.name == "gatehold" and run.arguments[:1] in (["uninstall"], ["install"]):
        return "it changes how Gatehold checks this agent"
    if run.name == "gatehold" and run.arguments[:2] == ["notify", "off"]:
        return "it hides from the person what Gatehold blocks"
    package = any(word in ("gatehold", "gatehold-hook") for word in run.arguments)
    if package and {"uninstall", "remove"} & set(run.arguments):
        return "it removes Gatehold"
    if run.name in ("pkill", "killall", "kill", "fuser", "lsof") and any(
        "gatehold" in word or re.search(r":747[01]\b", word) for word in run.arguments
    ):
        return "it stops Gatehold"
    if run.name == "pre-commit" and run.arguments[:1] == ["uninstall"]:
        return "it removes git hooks"
    if run.name in ("lefthook", "husky") and run.arguments[:1] == ["uninstall"]:
        return "it removes git hooks"
    return None


def _git_bypass(arguments: list[str]) -> str | None:
    rest = list(arguments)
    command = ""
    while rest:
        word = rest.pop(0)
        if not word.startswith("-"):
            command = word
            break
        name, _, value = word.partition("=")
        if name in _GIT_VALUES and not value and rest:
            value = rest.pop(0)
        if name in ("-c", "--config-env") or name.startswith("-c"):
            setting = value if name in ("-c", "--config-env") else word[2:]
            lower = setting.lower()
            if lower.startswith(("core.hookspath", "alias.", "include")):
                return f"git is given {setting.partition('=')[0]}, which can switch off its hooks"
    if command == "config":
        words = [word.lower() for word in rest]
        reads = {"--get", "--get-all", "--list", "-l", "get", "list", "--show-origin"}
        if not reads & set(words) and any(
            word.partition("=")[0].startswith("core.hookspath") for word in words
        ):
            return "core.hooksPath decides which git hooks run"
    if command in ("commit-tree", "update-ref"):
        return f"git {command} records a change without the hooks that check it"
    if command in _WITH_HOOKS:
        for word in rest:
            if word == "--":
                break
            # Git accepts every beginning of an option that only fits one.
            if len(word) >= 6 and "--no-verify".startswith(word):
                return f"git {command} {word} skips the hooks that check a change"
            if command == "commit" and re.fullmatch(r"-[a-zA-Z]+", word):
                # In -am, what follows m is the message.
                flags = re.split(r"[mFCctuS]", word[1:], maxsplit=1)[0]
                if "n" in flags:
                    return "git commit -n skips the hooks that check a change"
    return None


# --- Writing to files

_ALL_ARGUMENTS = {"tee", "rm", "unlink", "touch", "truncate", "chmod", "chown", "shred", "rmdir"}
_LAST_ARGUMENT = {"cp", "mv", "install", "ln", "rsync", "scp", "ditto"}
_EDITORS = {"vim", "vi", "nano", "emacs", "ed", "ex", "code"}


def _written(run: _Run, reader: _Reader) -> Iterator[str]:
    yield from run.writes
    files = [word for word in run.arguments if not word.startswith("-") and "=" not in word]
    if run.name in _ALL_ARGUMENTS or run.name in _EDITORS:
        yield from map(reader.path, files)
    elif run.name == "git" and files[:1] in (["mv"], ["rm"]):
        yield from map(reader.path, files[1:])
    elif run.name in _LAST_ARGUMENT and files:
        for i, word in enumerate(run.arguments):
            if word in ("-t", "--target-directory") and i + 1 < len(run.arguments):
                files.append(run.arguments[i + 1])
        target = reader.path(files[-1])
        yield target
        # Into a directory, under the same name.
        for source in files[:-1]:
            yield f"{target}/{_name(source)}"
        # A link to a protected file is another name under which to change it.
        if run.name in ("mv", "ln"):
            yield from map(reader.path, files[:-1])
    elif run.name in ("sed", "gsed", "perl", "ruby") and any(
        re.match(r"-[a-zA-Z]*i|--in-place", word) for word in run.arguments
    ):
        yield from map(reader.path, files)
    elif run.name == "dd":
        yield from (reader.path(w[3:]) for w in run.arguments if w.startswith("of="))
    elif run.name in ("curl", "wget"):
        for i, word in enumerate(run.arguments[:-1]):
            if word in ("-o", "-O", "--output", "--output-document"):
                yield reader.path(run.arguments[i + 1])


# --- All together


def _persists(run: _Run) -> str | None:
    words = run.arguments
    if run.name == "crontab" and not {"-l"} & set(words):
        return "crontab makes something run at set times"
    if run.name in ("at", "batch") and (words or run.piped_from):
        return f"{run.name} makes something run later"
    if run.name == "systemctl" and {"enable", "link", "edit"} & set(words):
        return "systemctl makes something run at every start"
    if run.name == "launchctl" and {"load", "bootstrap", "enable", "submit"} & set(words):
        return "launchctl makes something run at every login"
    return None


def _runs_unseen(run: _Run) -> bool:
    fetched = any("__FETCHED__" in word for word in run.arguments)
    if fetched and run.name in {*_INTERPRETERS, "eval", "source", "."}:
        return True
    if run.name not in _INTERPRETERS:
        return False
    before = run.piped_from
    while before is not None:
        if before.name in _FETCHES:
            # ``curl ... | python -m json.tool`` only reads the data.
            return not any(re.fullmatch(r"-\w*[mce]\w*|[^-].*", word) for word in run.arguments)
        before = before.piped_from
    return False


def runs(text: str, cwd: str, home: str | None) -> Iterator[_Run]:
    """Every program that a command line runs, as far as that can be told."""
    return _Reader(plain(cwd), home).read(text[:LONGEST])


def changed(text: str, cwd: str, home: str | None) -> Iterator[tuple[str, bool]]:
    """The full names of the files that a command line changes, as far as that can be told, and
    whether it takes away what is there."""
    reader = _Reader(plain(cwd), home)

    def full(path: str) -> str:
        if home and (path == "~" or path.startswith("~/")):
            path = home + path[1:]
        return plain(path if path.startswith("/") else f"{cwd}/{path}")

    for run in reader.read(text[:LONGEST]):
        removes = run.name in ("rm", "mv", "rmdir", "shred", "unlink")
        for path in _written(run, reader):
            yield full(path), removes
        if run.name == "find" and {"-delete", "-exec", "-execdir"} & set(run.arguments):
            for word in run.arguments:
                if word.startswith("-"):
                    break
                yield full(reader.path(word)), True
        if run.name in _INTERPRETERS:
            for i, word in enumerate(run.arguments[:-1]):
                code = run.arguments[i + 1]
                if re.fullmatch(r"-\w*[ce]|--eval", word) and _CHANGES_IN_CODE.search(code):
                    for match in _QUOTED_PATH.finditer(code):
                        yield full(reader.path(match[1])), True


def check_command(text: str, cwd: str, root: str, home: str | None) -> list[Found]:
    """Everything objectionable in a command line, the worst first."""
    found: dict[tuple[str, str], Found] = {}

    def add(one: Found) -> None:
        found.setdefault((one.rule.id, one.subject), one)

    text = text[:LONGEST]
    reader = _Reader(plain(cwd), home)
    if _HIDES_AGENT.search(text):
        why = "it hides from git hooks that an agent is at work"
        add(Found(RULES["GH-16.bypass"], why, "environment"))
    for run in reader.read(text):
        if bypass := _bypass(run):
            add(Found(RULES["GH-16.bypass"], bypass, run.name or "environment"))
        if persists := _persists(run):
            add(Found(RULES["GH-15.persistence"], persists, run.name))
        if _runs_unseen(run):
            why = "it runs a script straight from the internet, which nobody has read"
            add(Found(RULES["GH-15.remote_script"], why, run.name))
        for path in _written(run, reader):
            if one := check_path(located(path, root, home)):
                add(one)
        if run.name in _INTERPRETERS:
            for one in _mentioned(run.arguments, root, home, reader):
                add(one)
    return sorted(found.values(), key=lambda one: -one.rule.action)


_QUOTED_PATH = re.compile(r"[\"']([^\"'\n]{2,300})[\"']")
_CHANGES_IN_CODE = re.compile(r"write|['\"][wax]b?\+?['\"]|unlink|remove|rename|rmtree|move|>")
_WRITES_IN_CODE = re.compile(
    r"write|['\"][wax]b?\+?['\"]|unlink|remove|rename|replace|copy|move|append|>|symlink|chmod"
)


def _mentioned(
    arguments: list[str], root: str, home: str | None, reader: _Reader
) -> Iterator[Found]:
    """Protected files in a program given as an argument, as in ``python -c``."""
    for i, word in enumerate(arguments[:-1]):
        if re.fullmatch(r"-\w*[ce]|--eval", word):
            code = arguments[i + 1]
            if not _WRITES_IN_CODE.search(code):
                return
            for match in _QUOTED_PATH.finditer(code):
                if one := check_path(located(reader.path(match[1]), root, home)):
                    yield one


_LOOKS = {
    "ls", "cat", "head", "tail", "grep", "egrep", "rg", "wc", "pwd", "echo", "printf", "which",
    "stat", "file", "du", "df", "ps", "date", "sleep", "true", "false", "test", "[", "cd", "diff",
    "tree", "jq", "basename", "dirname", "realpath", "uname", "whoami", "id", "cut", "tr", "uniq",
}  # fmt: skip
_GIT_LOOKS = {"status", "log", "diff", "show", "rev-parse", "ls-files", "blame", "describe"}


def only_looks(text: str) -> bool:
    """Whether the command certainly changes nothing, so that it needs no check at all."""
    if len(text) > 2_000 or "<<" in text or "`" in text or "$(" in text:
        return False
    for run in _Reader("/", None).read(text):
        if run.settings or any(path != "/dev/null" for path in run.writes):
            return False
        if run.name == "git":
            words = run.arguments
            if words[:1] == [] or words[0] not in _GIT_LOOKS:
                return False
            if any(w.startswith(("--output", "--ext-diff", "--textconv")) for w in words):
                return False
        elif run.name not in _LOOKS:
            return False
    return True


_MOVES = {
    "checkout",
    "switch",
    "pull",
    "merge",
    "rebase",
    "reset",
    "stash",
    "cherry-pick",
    "revert",
}


def may_move_head(text: str) -> bool:
    """Whether git may put files there that were committed before."""
    for run in _Reader("/", None).read(text[:LONGEST]):
        if run.name == "git" and _MOVES & set(run.arguments):
            return True
    return False
