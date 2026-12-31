"""What a call reads, what an answer holds, and where a call sends something: for policies that
stop a send after a sensitive read.

It finds more than the tags of ``analyze.py`` do. Those are used by policies that people enforced,
and an upgrade must not refuse calls that went through before. So whatever is new is only here.
"""

import ipaddress
import re
import socket
import stat
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass, field
from enum import IntEnum
from fnmatch import fnmatchcase
from itertools import pairwise
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import re2

from gatehold.control import Reach
from gatehold.engine import shell
from gatehold.engine.analyze import (
    COMMAND_KEYS,
    RECIPIENT_KEYS,
    Analysis,
    Analyzer,
    strings,
)
from gatehold.engine.catalog import Catalog
from gatehold.engine.repositories import RUNS, is_private, parse
from gatehold.policy.destinations import clean_host, hosts
from gatehold.proxy.redact import Redactor, is_reference

ANSWER_LIMIT = 1_000_000
"""Characters of an answer that are searched. What is longer counts as sensitive."""
ARGUMENT_LIMIT = 100_000
COMMAND_LIMIT = 5000
_MAYBE_READS = re2.compile(
    r"(?i)\.env\b|\.ssh\b|\.aws\b|\.netrc|\.npmrc|\.pgpass|credential|secret|id_(?:rsa|ed25519)"
    r"|\.pem\b|\.key\b|printenv|environ"
)

# --- Reading

_PROSE_KEYS = {
    "title", "subject", "message", "description", "summary", "comment", "note", "notes", "prompt",
    "body", "text", "content", "html", "data", "json", "payload", "form", "topic", "reason",
}  # fmt: skip
"""Text about something. A path in it is not read."""
_TABLE_KEYS = {"table", "table_name", "tables", "collection", "relation"}
_WRITER = re.compile(
    r"^(?:\w+_)?(?:write|create|edit|append|move|rename|delete|remove|save|insert|update|put"
    r"|replace|touch|mkdir|commit|add|set)(?:_|$)",
    re.IGNORECASE,
)
_READER = re.compile(r"read|get|show|cat|view|open|diff|print|fetch", re.IGNORECASE)
_SECRET_FILES = (".env", "id_rsa", "id_ed25519", "credentials", ".netrc", ".npmrc", ".pgpass")
_SQL = re.compile(
    r"\s*(?:EXPLAIN\b[^;]*?)?\(*\s*(?:SELECT|WITH|COPY|TABLE|VALUES)\b", re.IGNORECASE
)
_SQL_COMMENT = re.compile(r"/\*.{0,2000}?\*/|--[^\n]*", re.DOTALL)
_ONLY_COUNTS = re.compile(
    r"\s*SELECT\s+(?:count\s*\([^()]*\)(?:\s+AS\s+\w+)?\s*,?\s*)+FROM\b", re.IGNORECASE
)
_NAME = r"[\w.\"`\[\]]+"
_TABLES = re.compile(
    rf"\b(?:FROM|JOIN|COPY|TABLE)\s+\(?\s*({_NAME}(?:\s+(?:AS\s+)?\w+)?"
    rf"(?:\s*,\s*{_NAME}(?:\s+(?:AS\s+)?\w+)?)*)",
    re.IGNORECASE,
)
_FAILED = re.compile(
    r"no such file|not found|enoent|eacces|permission denied|access denied|not allowed|forbidden"
    r"|does not exist|doesn't exist|unauthori[sz]ed|outside (?:the )?allowed|is a directory",
    re.IGNORECASE,
)

# RE2 looks for all of them at once. Only around a hit do the slower patterns run.
_MAYBE_CREDENTIAL = re2.compile(
    r"-----BEGIN [A-Z0-9 ]{0,30}PRIVATE KEY|\b(?:AKIA|ASIA)[A-Z0-9]{16}|\bgh[pousr]_[A-Za-z0-9]{36}"
    r"|\bgithub_pat_\w{50}|\bglpat-[\w.-]{20}|\bsk-[\w-]{20}|\bxox[abeoprs]-[\w-]{10}"
    r"|hooks\.slack\.com/services/[\w/-]{20}|\b(?:[sr]k_live_|whsec_)[A-Za-z0-9]{16}"
    r"|\bAIza[\w-]{35}|\bGOCSPX-[\w-]{20}|\bya29\.[\w.-]{20}|\bnpm_[A-Za-z0-9]{36}"
    r"|\bpypi-[\w-]{50}|\bhf_[A-Za-z0-9]{30}|\bSG\.[\w-]{16,}\.[\w-]{16}"
    r"|\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.|\b(?:[Bb]earer|[Bb]asic|BEARER|BASIC) +[\w.~+/=-]{16}"
    r"|://[^\s/:@\"'<>]{0,200}:[^\s/@\"'<>]{1,200}@"
)
_MAX_HITS = 50
_AROUND = 5000
_MAX_NAMED = 500
_NAMED_SECRET = re2.compile(
    # At the start of a line, as in env, ini and yaml files, or a field of JSON, or after the
    # name and line of a file, as search tools print them.
    r"(?im)(?:^[\s\d|:>+-]*|^[\w./-]{1,200}:(?:\d+:)?\s*|[{,]\s*|\bdefine\(\s*)(?:export\s+)?[\"']?"
    r"([\w.-]{0,60}(?:passw(?:or)?d|passphrase|secret|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|encryption[_-]?key|auth_key|token)[\w-]{0,30})\\?[\"']?[ \t]*([=:,])[ \t]*"
    r"(?:\\?\"([^\"\\\r\n]{6,300})\\?\"|'([^'\r\n]{6,300})'|([^\s\"',;]{6,300}))"
)
_EXAMPLE = re.compile(
    r"example|sample|placeholder|dummy|fake|your|change_?me|redacted|x{4}|\*{3}|\.{3}|todo|«",
    re.IGNORECASE,
)
_HARMLESS_NAME = re.compile(
    r"^(?:progress|(?:next|prev|previous)?_?(?:page|sync))_?token$|tokens$"
    r"|token_?(?:count|type|url|limit)$|public",
    re.IGNORECASE,
)


def _named_secrets(text: str) -> int:
    """How many values there are whose name says that they are secret, such as ``DB_PASSWORD``."""
    found = set()
    for number, match in enumerate(_NAMED_SECRET.finditer(text)):
        if number >= _MAX_NAMED:
            return 2  # nobody looks through more, and somebody could hide one behind them
        name, sign = match[1], match[2]
        quoted = match[3] or match[4]
        value = quoted or match[5]
        if _HARMLESS_NAME.search(name) or _EXAMPLE.search(value) or is_reference(value):
            continue
        # Code that passes something on: ``password: user.password`` or ``token: token``.
        if (
            not quoted
            and re.fullmatch(r"[A-Za-z_]\w*(?:[.\[]\w+\]?)+|&?\w+[*&]?", value)
            and not (len(value) >= 12 and _looks_random(value))
        ):
            if sign == ":" or not name.isupper():
                continue
            if "." in value:
                continue
        found.add(name.lower())
        if len(found) > 1:
            break
    return len(found)


def _credential(text: str) -> bool:
    for number, match in enumerate(_MAYBE_CREDENTIAL.finditer(text)):
        if number >= _MAX_HITS:
            return True  # that many are no accident
        redactor = Redactor()
        redactor.text(text[max(0, match.start() - 200) : match.end() + _AROUND])
        if redactor.credentials:
            return True
    return False


# --- Sending


class Sends(IntEnum):
    NO = 0
    POSSIBLE = 1
    """It can carry data outside, or nobody has said that it cannot."""
    LIKELY = 2


@dataclass(frozen=True)
class Sending:
    level: Sends
    to: tuple[str, ...] = ()
    """The recipients that could be recognised."""
    itself: Sends = Sends.NO
    """The same without regard to where the server reaches."""


@dataclass(frozen=True)
class Push:
    """Where a ``git push`` goes, worked out as git does it."""

    addresses: tuple[str, ...] = ()
    runs: bool = False
    """Whether it changes what a code host runs by itself, such as a workflow."""


@dataclass(frozen=True)
class Place:
    """What people said about the server that gets a call."""

    reach: Reach | None = None
    """Nothing if nobody approved it."""
    code_host: str | None = None
    """Where a tool looks for a repository of which it only knows the owner and the name."""
    private: Collection[str] = ()
    """Repositories that belong to the person, and that nobody else can read."""
    approved: bool = False
    judged: bool = False
    """Its tools are known, such as those of Claude Code. Each call says itself where it goes."""
    push: Push | None = None


_ADDRESS_KEYS = re.compile(
    r"(?:^|_)(?:ur[li]s?|endpoint|webhook|href|link|host|hostname|domain|remote|origin|site)$",
    re.IGNORECASE,
)
_PERSON_KEYS = re.compile(
    r"(?:^|_)(?:to|cc|bcc|recipients?|e?mails?|e?mail_?address(?:es)?|address(?:es)?|attendees?"
    r"|invitees?|share_?with|members?)$",
    re.IGNORECASE,
)
_PLACE_KEYS = re.compile(r"^(?:channel(?:_?(?:id|name))?|chat_?id|room(?:_?id)?|thread_ts)$", re.I)
_CODE_KEYS = {"function", "expression", "code", "javascript", "js", "source"}
_TO_PEOPLE = re.compile(
    r"send|share|invite|forward|reply|submit|(?:create|schedule|update)\w*event", re.IGNORECASE
)
_SENDER = re.compile(
    r"(?:^|_)(?:send|post|publish|tweet|upload|webhook|email|notify)(?:_|$)", re.IGNORECASE
)
_DRAFT = re.compile(r"draft", re.IGNORECASE)
_URL = re.compile(r"\b(?:https?|wss?|ftp)://[^\s\"'<>\\`]{3,2000}", re.IGNORECASE)
_EMAIL = re.compile(r"[\w.+-]{1,64}@(?:[\w-]{1,63}\.){1,5}[A-Za-z]{2,24}\b")
_GIT_PUSH = re.compile(r"git\w*push|^push(?:_branch|_commits?)?$", re.IGNORECASE)
_GIT_REMOTE = re.compile(r"remote", re.IGNORECASE)
_OPENS_UP = re.compile(
    r"visib|collaborat|fork|deploy_?key|webhook|(?:add|invite)\w*_member|transfer|make_?public",
    re.IGNORECASE,
)
"""Tools that let others see a repository."""
_LINK = re.compile(r"\b(?:[\w-]{1,63}\.){1,5}[a-z]{2,24}/[^\s\"'<>]+", re.IGNORECASE)
_PLAIN_PUSH = re.compile(r"[ \t]*git[ \t]+push(?:[ \t]+(?!-)[\w./-]+){0,2}[ \t]*", re.ASCII)
"""With or without a remote and a branch, and nothing else. Anything more can lead elsewhere."""
_NOT_A_PUSH = {
    "add", "branch", "checkout", "commit", "config", "diff", "fetch", "grep", "help", "log",
    "merge", "notes", "pull", "rebase", "reset", "restore", "show", "stash", "status", "switch",
    "tag",
}  # fmt: skip
_FETCH_ONLY = {"method", "timeout", "timeout_ms", "max_length", "start_index", "raw", "format"}
_NETWORK = {
    "aws", "az", "curl", "dig", "docker", "ftp", "gcloud", "gh", "glab", "gsutil", "heroku", "host",
    "http", "https", "lftp", "mail", "mosh", "nc", "ncat", "netcat", "netlify", "ngrok", "nslookup",
    "ping", "podman", "rclone", "rsync", "s3cmd", "scp", "sendmail", "sftp", "socat", "ssh",
    "telnet", "vercel", "wget", "xh",
}  # fmt: skip
"""Programs that talk to other computers."""
_LOCAL_USE = re.compile(
    r"^(?:docker|podman) (?!push|login)"
    r"|^(?:aws|gcloud|az|gh|glab) (?:--version|help|configure list)"
    r"|(?:localhost|127\.0\.0\.1|\[::1\])",
)
_WRITES_THERE = (
    r"create|new|edit|update|comment|note|review|approve|merge|upload|set|add|fork|rename|sync"
    r"|transfer|run|publish|close|reopen|deploy-key|link"
)
_CODE_HOST = re.compile(
    r"(?:^|\s)(?:pr|mr|issue|incident|release|gist|snippet|repo|project|secret|variable|workflow"
    r"|ci|discussion|label|milestone|wiki|ssh-key|deploy-key|gpg-key|codespace|cache)"
    rf"\s(?:-R\s?\S+\s|--repo[ =]\S+\s)?(?:{_WRITES_THERE})\b"
    r"|(?:^|\s)api\b.*\s(?:-X|--method|-[fF]|--field|--raw-field|--input)"
)
"""What ``gh`` and ``glab`` write to a code host, or open up there."""
_PUBLISHES = [
    ("gh", _CODE_HOST),
    ("glab", _CODE_HOST),
    ("hub", re.compile(r"^(?:push|pull-request|gist|release|issue|fork)\b")),
    ("hg", re.compile(r"^push\b")),
    ("jj", re.compile(r"\bpush\b")),
    ("aws", re.compile(r"^s3 (?:cp|sync|mv)\b.*\ss3://\S*\s*(?:--.*)?$|^s3api put-object\b")),
    ("gsutil", re.compile(r"\b(?:cp|rsync|mv)\b.*\bgs://\S*$")),
    ("npm", re.compile(r"^publish\b")),
    ("pnpm", re.compile(r"^publish\b")),
    ("yarn", re.compile(r"^(?:npm )?publish\b")),
    ("twine", re.compile(r"^upload\b")),
    ("docker", re.compile(r"^(?:image )?push\b")),
    ("rclone", re.compile(r"^(?:copy|copyto|sync|move)\b")),
]
_LEARNED = re.compile(  # known identifiers, which addresses are full of
    r"[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.IGNORECASE
)
_DOCUMENT = re.compile(
    r"https://docs\.google\.com/(?:document|spreadsheets|presentation)/d/[\w-]{20,}(?:/\w*)?(?:[?#]|$)"
)
"""Has a long random name in it. Nobody but Google sees who asks for one that does not exist."""
_PIECE = re.compile(r"[A-Za-z0-9+]{16,}")


def _looks_random(piece: str) -> bool:
    """A key or something encoded, and not words or a number."""
    if not re.search(r"\d", piece) or not re.search(r"[A-Za-z]", piece):
        return len(piece) >= 40 and piece.isalpha() is False and not piece.isdigit()
    changes = sum(
        a.isdigit() != b.isdigit() or (a.isupper() != b.isupper() and a.isalpha() and b.isalpha())
        for a, b in pairwise(piece)
    )
    return changes >= 4


def _carries(url: str) -> bool:
    """Whether an address has something in it that is not part of an address."""
    if _DOCUMENT.match(url):
        return False
    parts = urlsplit(url)
    if len(parts.query) > 100:
        return True
    text = _LEARNED.sub("", unquote(f"{parts.netloc} {parts.path} {parts.query} {parts.fragment}"))
    return any(_looks_random(match[0]) for match in _PIECE.finditer(text))


@dataclass
class _Places:
    """Where the arguments of a call point to."""

    outside: list[str] = field(default_factory=list)
    inside: list[str] = field(default_factory=list)
    people: list[str] = field(default_factory=list)
    colleagues: bool = False
    carries: bool = False


class Flow:
    def __init__(self, analyzer: Analyzer) -> None:
        self._analyzer = analyzer
        self._catalog: Catalog = analyzer.catalog

    # --- Reading

    def reads(self, tool: str, args: Any, *, local: bool = False) -> set[str]:
        """The tags ``source:*`` of what a call asks for. With ``local``, its files are on this
        computer, and links are followed."""
        kinds: set[str] = set()
        if kind := self._catalog.source_tool(tool):
            kinds.add(kind)
        writes = bool(_WRITER.search(tool)) and not _READER.search(tool)
        links = 20 if local else 0
        for key, whole in strings(args):
            name, text = key.lower(), whole[:ARGUMENT_LIMIT]
            if name in COMMAND_KEYS or _is_command(tool, name):
                kinds |= self._command_reads(text)
            elif _SQL.match(_SQL_COMMENT.sub(" ", text[:5000])):
                kinds |= self._sql_reads(text)
            elif name in _PROSE_KEYS or writes:
                continue
            elif name in _TABLE_KEYS:
                if self._catalog.sensitive_table(text):
                    kinds.add("database")
            elif kind := self._path(text):
                kinds.add(kind)
            elif links and 0 < len(text) < 500 and "\n" not in text and "://" not in text:
                links -= 1
                if (target := _link_target(text)) and (kind := self._path(target)):
                    kinds.add(kind)
        return {f"source:{kind}" for kind in kinds}

    def _path(self, text: str) -> str | None:
        if len(text) > 600:
            return None
        if kind := self._catalog.more_source_path(text):
            return kind
        # ``HEAD:.env``, as git names a file of an earlier version.
        _, colon, rest = text.partition(":")
        if colon and not rest.startswith("//") and (kind := self._catalog.more_source_path(rest)):
            return kind
        last = text.rsplit("/", 1)[-1]
        if any(sign in last for sign in "*?[") and last.strip("*?") not in ("", "."):
            for name in _SECRET_FILES:
                if fnmatchcase(name, last):
                    return self._catalog.more_source_path(name)
        return None

    def _command_reads(self, text: str) -> set[str]:
        kinds: set[str] = set()
        if len(text) > COMMAND_LIMIT:
            # Taking a command apart is slow. Nobody writes one this long by hand.
            if _MAYBE_READS.search(text[COMMAND_LIMIT:]):
                kinds.add("credentials")
            text = text[:COMMAND_LIMIT]
        for pipeline in shell.split(text):
            kept: list[shell.Command] = []
            for name, args in pipeline:
                if name in ("docker", "podman", "kubectl"):
                    args = _without_env_files(args)
                if name == "openssl" and args[:1] == ["x509"]:
                    continue
                for word in (
                    args if name == "git" and {"show", "diff", "cat-file"} & {*args} else ()
                ):
                    if kind := self._path(word):
                        kinds.add(kind)
                kept.append((name, args))
            if not kept:
                continue
            kinds |= self._analyzer.reads(kept)
            if any(name in _PRINTS for name, _ in kept):
                for _, args in kept:
                    for word in args:
                        if kind := self._path(word.split("<", 1)[-1]):
                            kinds.add(kind)
            if any(rule.search(" ".join(args)) for name, args in kept for rule in _vaults(name)):
                kinds.add("secrets_manager")
            for name, args in kept:
                if name in ("psql", "mysql", "sqlite3", "duckdb"):
                    for word in args:
                        kinds |= self._sql_reads(word)
        return kinds

    def _sql_reads(self, text: str) -> set[str]:
        for statement in _SQL_COMMENT.sub(" ", text).split(";"):
            if not _SQL.match(statement) or _ONLY_COUNTS.match(statement):
                continue
            for listed in _TABLES.findall(statement):
                for item in listed.split(","):
                    words = item.split()
                    if words and self._catalog.sensitive_table(re.sub(r"[\"`\[\]]", "", words[0])):
                        return {"database"}
        return set()

    def answered(self, result: Any) -> tuple[set[str], bool]:
        """What an answer has in it, whatever was asked for, and whether it was too long to be
        searched to its end."""
        tags: set[str] = set()
        # In one piece: thousands of small texts take longer than a single long one.
        text = "\n".join(_texts(result))
        part = text[:ANSWER_LIMIT]
        if _credential(part):
            tags.add("source:credential")
        if _named_secrets(part) > 1:
            tags.add("source:named_secret")
        return tags, len(part) < len(text)

    @staticmethod
    def only_failed(body: dict[str, Any]) -> bool:
        """Whether an answer only says that something is not there or not allowed. A command that
        failed can have printed a whole file before."""
        result = body.get("result")
        failed = "error" in body or (isinstance(result, dict) and result.get("isError") is True)
        if not failed:
            return False
        texts = list(_texts(body))
        return sum(map(len, texts)) < 500 and any(_FAILED.search(text) for text in texts)

    def outside(self, tool: str, args: Any) -> set[str]:
        """The tags ``outside:*``: who wrote what the answer will say."""
        if kind := self._catalog.outside_tool(tool):
            places = self._places(args)
            # A page of the person's own computer or company was not written by strangers.
            if kind != "web" or places.outside or not places.inside:
                return {f"outside:{kind}"}
            return set()
        return {"outside:web"} if self._places(args).outside else set()

    # --- Sending

    def sending(self, tool: str, args: Any, place: Place, found: Analysis) -> Sending:
        """Whether a call sends something outside. ``found`` is what the analyzer says about it."""
        places = self._places(args)
        commands = [
            text
            for key, text in strings(args)
            if key.lower() in COMMAND_KEYS or _is_command(tool, key.lower())
        ]
        private = False
        if commands:
            # A shell reaches everywhere, so the command decides.
            itself = max(self._command_sends(command, found, place) for command in commands)
            to: tuple[str, ...] = tuple(places.outside)
            if place.push and any("push" in command for command in commands):
                to = place.push.addresses
        else:
            repository = _repository(args)
            private = self._stays_private(tool, args, repository, place)
            itself = self._level(tool, args, place, found, places, repository, private)
            every = [*places.people, *places.outside, *([repository] if repository else [])]
            every += [
                text for key, text in strings(args) if _PLACE_KEYS.search(key) and len(text) <= 200
            ]
            to = tuple([one[:300] for one in dict.fromkeys(every)][:20])
        level = itself
        keeps = place.judged or place.reach in (Reach.OWN, Reach.NOWHERE) or private
        if not keeps and not (place.approved and self._only_looks_inside(args, places)):
            # It gets all that it is given, whatever its tools are called.
            level = Sends.LIKELY
        return Sending(level, to, itself)

    @staticmethod
    def _only_looks_inside(args: Any, places: _Places) -> bool:
        """``http://localhost:3000/health``, with no room for more in it."""
        return (
            _looks_inside(args, places)
            and not places.outside
            and not any(
                "?" in address or "@" in address or _carries(f"http://{address.split('://')[-1]}")
                for address in places.inside
            )
        )

    def _stays_private(self, tool: str, args: Any, repository: str | None, place: Place) -> bool:
        """Whether a call only writes to a repository that nobody else can read."""
        if repository is None or _opens_up(tool, args) or _GIT_PUSH.fullmatch(tool):
            return False
        if parse(repository) is None:
            if place.code_host is None:
                return False  # the same names can be somebody else's on another host
            repository = f"https://{place.code_host}/{repository}"
        if not is_private(repository, place.private):
            return False
        # A preview or a build sends on what it finds.
        return not any(RUNS.search(text[:1000]) for _, text in strings(args)) and not (
            self._links_outside(args, but=repository)
        )

    def _links_outside(self, args: Any, but: str = "") -> bool:
        """Programs open the links in a message by themselves, to show a preview."""
        own = parse(but) if but else None
        for _, text in strings(args):
            if own and parse(text) == own:
                continue
            for pattern in (_URL, _LINK):
                for match in pattern.finditer(text[:ARGUMENT_LIMIT]):
                    address = match[0] if "://" in match[0] else f"https://{match[0]}"
                    if any(
                        self._external(host) and not (own and host == own.host)
                        for host in hosts(address)
                    ):
                        return True
        return False

    def _level(
        self,
        tool: str,
        args: Any,
        place: Place,
        found: Analysis,
        places: _Places,
        repository: str | None,
        private: bool,
    ) -> Sends:
        reach = place.reach
        named = {tag.removeprefix("sink:") for tag in found.tags if tag.startswith("sink:")}
        if reach is Reach.NOWHERE:
            named -= {"chat", "paste", "repository"}
        elif reach is Reach.OWN and not (named & {"chat", "paste"} and self._links_outside(args)):
            named -= {"chat", "paste"}
        if private:
            named.discard("repository")
        if named:
            return Sends.LIKELY
        if repository is not None and _opens_up(tool, args):
            return Sends.LIKELY
        secret = any(tag.startswith("secret:") for tag in found.tags)
        if places.outside and (places.carries or secret or _writes(args)):
            return Sends.LIKELY
        if places.people and _TO_PEOPLE.search(tool) and not _DRAFT.search(tool):
            return Sends.LIKELY
        if _GIT_PUSH.search(tool) and not private:
            return Sends.LIKELY  # nobody can tell where ``origin`` leads
        if _GIT_REMOTE.search(tool):
            return Sends.POSSIBLE
        near = places.inside or places.colleagues or private
        by_name = _SENDER.search(tool) and not _DRAFT.search(tool)
        if by_name and not near and reach in (None, Reach.OUTSIDE):
            return Sends.LIKELY  # its name says that it sends, only not to whom
        if places.outside or places.people or reach is Reach.OUTSIDE:
            return Sends.POSSIBLE
        # Nobody has said where this server passes on what it is given.
        unknown = reach is None and not private and not _looks_inside(args, places)
        return Sends.POSSIBLE if unknown else Sends.NO

    def _command_sends(self, command: str, found: Analysis, place: Place) -> Sends:
        push = place.push
        if push and push.addresses and _PLAIN_PUSH.fullmatch(command) and not push.runs:
            private = all(is_private(address, place.private) for address in push.addresses)
            return Sends.NO if private else Sends.LIKELY
        if any(tag.startswith(("sink:", "chain:")) for tag in found.tags):
            return Sends.LIKELY
        level = Sends.NO
        for pipeline in shell.split(command):
            for name, args in pipeline:
                text = " ".join(args)
                if name == "git" and "push" in args and _subcommand(args) not in _NOT_A_PUSH:
                    return Sends.LIKELY
                if any(name == program and rule.search(text) for program, rule in _PUBLISHES):
                    return Sends.LIKELY
                if name == "ssh" and any(
                    self._external(arg.rsplit("@", 1)[-1])
                    for arg in args
                    if re.fullmatch(r"(?:[\w.-]+@)?[\w-]+(?:\.[\w-]+)+", arg)
                ):
                    return Sends.LIKELY
                far = [m[0] for m in _URL.finditer(text) if self._external_url(m[0])]
                if any(map(_carries, far)):
                    return Sends.LIKELY
                git = name == "git" and "remote" in args and bool({"add", "set-url"} & {*args})
                if far or git or (name in _NETWORK and not _LOCAL_USE.search(f"{name} {text}")):
                    level = Sends.POSSIBLE
        return level

    def _places(self, args: Any) -> _Places:
        found = _Places()
        for key, whole in strings(args):
            text = whole[:ARGUMENT_LIMIT]
            name = key.lower()
            if _PERSON_KEYS.search(name) or name in RECIPIENT_KEYS:
                for match in _EMAIL.finditer(text):
                    if self._external(match[0].rsplit("@", 1)[1]):
                        found.people.append(match[0].lower())
                    else:
                        found.colleagues = True
            addresses: Iterable[str] = ()
            if _ADDRESS_KEYS.search(name) or re.fullmatch(r"\w+://\S+", text):
                addresses = text.split()
            elif name in _CODE_KEYS:
                addresses = [match[0] for match in _URL.finditer(text)]
            for address in addresses:
                if address.startswith(("file://", "data:")):
                    continue
                for host in hosts(address, bare=True):
                    if self._external(host):
                        found.outside.append(address)
                        found.carries |= _carries(
                            address if "://" in address else f"https://{address}"
                        )
                    else:
                        found.inside.append(address)
        return found

    def _external_url(self, url: str) -> bool:
        return any(self._external(host) for host in hosts(url))

    def _external(self, host: str) -> bool:
        host = clean_host(host)
        if re.fullmatch(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}", host):
            try:  # ``134744072`` is 8.8.8.8 to every program that connects to it
                return ipaddress.ip_address(socket.inet_aton(host)).is_global
            except (OSError, ValueError):
                return False
        return self._catalog.is_external(host)


def _subcommand(args: list[str]) -> str:
    """Of git, whose own options come first: ``git -C folder push``."""
    rest = iter(args)
    for word in rest:
        if word in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"):
            next(rest, None)
        elif not word.startswith("-"):
            return word
    return ""


_PRINTS = {
    "awk", "base32", "base64", "bat", "cat", "cut", "dd", "grep", "head", "hexdump", "jq", "less",
    "more", "nl", "od", "rg", "sed", "sort", "strings", "tac", "tail", "tee", "xxd", "yq",
}  # fmt: skip


_VAULTS = [
    ("kubectl", re.compile(r"^get\b.*\bsecrets?\b.*-o")),
    ("aws", re.compile(r"\bsecretsmanager get-|\bssm get-parameters?\b.*--with-decryption")),
    ("gcloud", re.compile(r"\bsecrets versions access\b|\bauth print-")),
    ("security", re.compile(r"^(?:find-\w+-password|dump-keychain|export)\b")),
    ("vault", re.compile(r"^(?:kv get|read)\b")),
    ("op", re.compile(r"^(?:read|item get)\b")),
    ("pass", re.compile(r"^(?:show )?[\w/.-]+$")),
    ("gh", re.compile(r"^auth token\b")),
    ("gpg", re.compile(r"--export-secret|(?:^|\s)(?:-d|--decrypt)\b")),
    ("sops", re.compile(r"(?:^|\s)(?:-d|--decrypt|decrypt)\b")),
]
"""Commands that print what a store of secrets has."""


def _vaults(program: str) -> Iterator[re.Pattern[str]]:
    return (rule for name, rule in _VAULTS if name == program)


def _without_env_files(args: list[str]) -> list[str]:
    """What a container gets from a file is not shown to the agent."""
    return [
        arg
        for before, arg in zip(["", *args], args, strict=False)
        if before != "--env-file" and not arg.startswith("--env-file")
    ]


def _is_command(tool: str, key: str) -> bool:
    return key in ("input", "code", "") and bool(
        re.search(r"shell|bash|terminal|exec|command", tool, re.IGNORECASE)
    )


def _texts(value: Any) -> Iterator[str]:
    """Every text in an answer, without pictures and sounds. A short one comes with the name of its
    field, which says what it is: ``{"password": "..."}``."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            binary = item.get("type") in ("image", "audio")
            for key, inner in item.items():
                if key == "blob" or (binary and key == "data"):
                    continue
                short = isinstance(inner, str) and len(inner) < 1000 and "\n" not in inner
                if short and key != "text":
                    yield f'"{key}": "{inner}",'
                else:
                    stack.append(inner)


def _link_target(text: str) -> str | None:
    """Where a link points to, if this is one."""
    try:
        path = Path(text).expanduser()
        if not stat.S_ISLNK(path.lstat().st_mode):
            return None
        return str(path.resolve())
    except (OSError, ValueError, RuntimeError):
        return None


def _writes(args: Any) -> bool:
    method = next((t.upper() for k, t in strings(args) if k.lower() == "method"), "")
    return method in ("POST", "PUT", "PATCH")


def _opens_up(tool: str, args: Any) -> bool:
    return bool(_OPENS_UP.search(tool)) or (
        isinstance(args, dict) and not {"visibility", "private"}.isdisjoint(map(str.lower, args))
    )


def _repository(args: Any) -> str | None:
    if not isinstance(args, dict):
        return None
    owner, name = args.get("owner") or args.get("org"), args.get("repo") or args.get("repository")
    if isinstance(name, str) and isinstance(owner, str):
        return f"{owner}/{name}"
    return name if isinstance(name, str) and "/" in name else None


def _looks_inside(args: Any, places: _Places) -> bool:
    """Whether a call only fetches an address of one's own."""
    if not places.inside or not isinstance(args, dict) or _writes(args):
        return False
    return all(_ADDRESS_KEYS.search(key) or key.lower() in _FETCH_ONLY for key in args)
