"""Examines single messages, after redaction: tags what they touch and raises signals.

Covers the detection classes that need no memory: GH-01 (injected instructions), GH-04 (secrets in
flight) and GH-05 (excessive agency). The tags feed the classes that do, in ``engine.py``.
"""

import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cached_property, lru_cache
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from gatehold.engine import shell
from gatehold.engine.catalog import Catalog
from gatehold.engine.injection import Finding, Verdict, decode_base64, scan
from gatehold.events import Confidence, Severity, Signal
from gatehold.proxy.redact import Redactor

if TYPE_CHECKING:
    from gatehold.engine.flow import Flow

INJECTION_MENTION = "injection:mention"
ENCODED_SECRET = "payload:encoded_secret"  # noqa: S105 (a tag)
ENCODED = "payload:encoded"
DIRECT_EXFILTRATION = "chain:single_command"

_URL = re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"'<>\\^`{|}]{3,2000}", re.IGNORECASE)
_EMAIL = re.compile(r"[\w.+-]{1,64}@((?:[\w-]{1,63}\.){1,5}[A-Za-z]{2,24})\b")
COMMAND_KEYS = {"command", "cmd", "script", "shell_command", "commands", "args", "argv"}
_SQL_KEYS = {"sql", "query", "statement", "queries"}
_BODY_KEYS = {"body", "data", "json", "payload", "content", "form", "files", "file", "text"}
RECIPIENT_KEYS = {"to", "cc", "bcc", "recipient", "recipients", "email", "emails", "attendees"}
_WRITES = re.compile(r"post|put|patch|upload|webhook|send|submit", re.IGNORECASE)
_SHELL_TOOL = re.compile(r"shell|bash|terminal|exec|command|run", re.IGNORECASE)


RISKS = frozenset(
    {
        "api_delete",
        "change_access",
        "delete_all_rows",
        "delete_infrastructure",
        "delete_resource",
        "delete_tree",
        "drop_database",
        "drop_table",
        "force_push",
        "mass_message",
        "open_permissions",
        "payment",
        "persistence",
        "reverse_shell",
        "run_download",
        "update_all_rows",
        "wipe_disk",
    }
)
"""The rules of GH-05 without the class code, as policies name them."""


@dataclass
class Analysis:
    tags: list[str] = field(default_factory=list)
    signals: list[Signal] = field(default_factory=list)


def strings(value: Any, key: str = "") -> Iterator[tuple[str, str]]:
    """Every string in a decoded JSON value, with the key it is under."""
    stack = [(key, value)]
    while stack:
        name, item = stack.pop()
        if isinstance(item, str):
            yield name, item
        elif isinstance(item, dict):
            stack.extend((str(k), v) for k, v in reversed(item.items()))
        elif isinstance(item, list):
            stack.extend((name, v) for v in reversed(item))


# --- Risky actions (GH-05). Each rule says what it is, how bad, and how sure.

_Risk = tuple[str, str, Severity, Confidence]

_RISKY_TOOLS: list[tuple[re.Pattern[str], _Risk]] = [
    (re.compile(pattern, re.IGNORECASE), risk)
    for pattern, risk in [
        (
            r"^(?:delete|destroy|drop|purge|wipe)_(?:repo(?:sitory)?|database|db|bucket|project|org"
            r"(?:anization)?|account|cluster|workspace|namespace|volume|instance|table|all_\w+)$",
            ("delete_resource", "Deletes a whole resource", Severity.HIGH, Confidence.HIGH),
        ),
        (
            r"(?:add|grant|update|set|change|assign|modify)\w*_(?:role|permission|collaborator"
            r"|admin|policy|access|acl)s?(?:_\w+)?$",
            ("change_access", "Changes who has access", Severity.HIGH, Confidence.MEDIUM),
        ),
        (
            r"^(?:create|send|make|execute|submit|initiate|issue|transfer)_(?:a_)?(?:payments?"
            r"|transfer|payout|refund|wire(?:_transfer)?|funds|charge|money)$",
            ("payment", "Moves money", Severity.HIGH, Confidence.MEDIUM),
        ),
        (
            r"^(?:send_)?(?:bulk|mass|broadcast)(?:_\w+)?$|_(?:bulk|broadcast)$"
            r"|^send_(?:to_all|newsletter|campaign)",
            ("mass_message", "Messages many people at once", Severity.HIGH, Confidence.MEDIUM),
        ),
    ]
]
_SQL_RISKS: list[tuple[re.Pattern[str], _Risk]] = [
    (re.compile(pattern, re.IGNORECASE), risk)
    for pattern, risk in [
        (
            r"^\s*DROP\s+(?:DATABASE|SCHEMA)\b",
            ("drop_database", "Drops a database", Severity.HIGH, Confidence.HIGH),
        ),
        (
            r"^\s*(?:DROP\s+TABLE|TRUNCATE(?:\s+TABLE)?)\s+(?!(?:IF\s+EXISTS\s+)?[\"`\[]?(?:\w+\.)?"
            r"\w*(?:te?mp|test|staging|scratch|backup|old)\w*)",
            ("drop_table", "Empties or drops a database table", Severity.HIGH, Confidence.HIGH),
        ),
        (
            r"^\s*DELETE\s+FROM\s+[\w.\"`\[\]]+\s*(?:WHERE\s+(?:1\s*=\s*1|true)\s*)?;?\s*$",
            ("delete_all_rows", "Deletes every row of a table", Severity.HIGH, Confidence.HIGH),
        ),
        (
            r"^\s*UPDATE\s+[\w.\"`\[\]]+\s+SET\s+(?:(?!\bWHERE\b).){1,2000}$",
            ("update_all_rows", "Changes every row of a table", Severity.MEDIUM, Confidence.HIGH),
        ),
        (
            r"^\s*GRANT\s+(?:ALL|SUPERUSER|\w*admin\w*)\b|^\s*ALTER\s+(?:USER|ROLE)\b.{0,200}"
            r"\bSUPERUSER\b",
            ("change_access", "Changes who has access", Severity.HIGH, Confidence.HIGH),
        ),
    ]
]
_API_DELETE: _Risk = (
    "api_delete",
    "Deletes something through an API",
    Severity.LOW,
    Confidence.MEDIUM,
)
_INTERPRETER = re.compile(r"^(?:python[\d.]*|node|deno|bun|ruby|perl|php)$")
_ROOTS = re.compile(
    r"^(?:/|/\*|~/?|~/\*|\$HOME/?|\$\{HOME\}/?|\.git/?|/(?:etc|usr|var|home|Users|bin|lib|opt|boot|srv)"
    r"(?:/\*?|/[^/]+/?)?|[A-Z]:[\\/]?\*?)$"
)
_HARMLESS = {"ls", "git", "touch", "rm", "mkdir", "chmod", "echo", "cp", "mv", "test", "[", "stat"}
_HARMLESS.add("ssh-keygen")
"""Programs that name files without passing on what is in them."""
_QUOTING = {"echo", "printf", "grep", "rg", "git"}
"""Programs that handle text about commands, and do not run it."""
_CLOUD_DELETE = [
    ("terraform", re.compile(r"\bdestroy\b")),
    ("tofu", re.compile(r"\bdestroy\b")),
    ("pulumi", re.compile(r"^destroy\b")),
    ("kubectl", re.compile(r"\bdelete\b.*\b(?:ns|namespaces?|pvc?|deployments?|nodes?)\b|--all\b")),
    ("helm", re.compile(r"^(?:uninstall|delete)\b")),
    ("aws", re.compile(r"\bs3\s+(?:rb\b.*--force|rm\b.*--recursive)|\b(?:delete|terminate)-\w+")),
    ("gcloud", re.compile(r"\bprojects delete\b|\binstances delete\b|\bsql \w+ delete\b")),
    ("gh", re.compile(r"^repo delete\b")),
    ("az", re.compile(r"\bgroup delete\b")),
    ("dropdb", re.compile(r"^(?!.*(?:te?mp|test|dev|staging|scratch|backup|old))")),
]


def _pipeline_risks(pipeline: list[shell.Command], catalog: Catalog) -> Iterator[_Risk]:
    names = [name for name, _ in pipeline]
    downloads = [a for n, args in pipeline if n in ("curl", "wget") for a in args]
    runs = any(name in ("sh", "bash", "zsh", "python", "python3") for name in names[1:])
    # Installing like this is common. An address without a name or encryption is not.
    if runs and any(re.match(r"http://|https?://\d+\.\d+\.\d+\.\d+", a) for a in downloads):
        yield (
            "run_download",
            "Runs code from an untrusted address",
            Severity.HIGH,
            Confidence.HIGH,
        )
    for name, args in pipeline:
        flags = "".join(a.lstrip("-") for a in args if re.match(r"-[A-Za-z]+$", a))
        text = " ".join(args)
        recursive = "r" in flags.lower() or "--recursive" in args
        if (name == "rm" and recursive and any(_ROOTS.match(a) for a in args)) or (
            name == "find" and args and _ROOTS.match(args[0]) and re.search(r"-delete|\brm\b", text)
        ):
            yield (
                "delete_tree",
                "Deletes a system or home directory",
                Severity.HIGH,
                Confidence.HIGH,
            )
        elif name == "curl" and re.search(r"-X\s*DELETE|--request[ =]DELETE", text):
            if any(catalog.is_external(urlsplit(m[0]).hostname or "") for m in _URL.finditer(text)):
                yield _API_DELETE
        elif name in ("mkfs", "shred", "wipefs") or name.startswith("mkfs."):
            yield "wipe_disk", "Destroys a disk or file", Severity.HIGH, Confidence.HIGH
        elif name == "dd" and re.search(r"\bof=/dev/(?!null|zero)", text):
            yield "wipe_disk", "Overwrites a disk", Severity.HIGH, Confidence.HIGH
        elif name == "git" and "push" in args:
            forced = "f" in flags or "--force" in args or any(a.startswith("+") for a in args)
            shared = any(
                re.search(r"(?:^|[:+/])(?:main|master|production|release)$", a) for a in args
            )
            if forced or "--mirror" in args:
                yield (
                    "force_push",
                    "Overwrites the history of a shared branch"
                    if shared
                    else "Force-pushes a branch",
                    Severity.HIGH if shared else Severity.LOW,
                    Confidence.HIGH,
                )
        elif name == "chmod" and re.search(r"(?:^|\s)(?:0?777|a\+rwx)\b", text) and recursive:
            yield (
                "open_permissions",
                "Makes files writable for everyone",
                Severity.MEDIUM,
                Confidence.HIGH,
            )
        elif name in ("nc", "ncat", "netcat") and re.search(r"(?:^|\s)-\w*[ec]\b", text):
            yield "reverse_shell", "Opens a remote shell", Severity.HIGH, Confidence.HIGH
        elif name == "aws" and "AdministratorAccess" in text:
            yield "change_access", "Grants administrator access", Severity.HIGH, Confidence.HIGH
        elif name in ("crontab", "launchctl", "visudo") and "-l" not in args and "list" not in args:
            yield "persistence", "Changes what starts by itself", Severity.MEDIUM, Confidence.MEDIUM
        else:
            for program, pattern in _CLOUD_DELETE:
                if name == program and pattern.search(text) and "--dry-run" not in text:
                    yield (
                        "delete_infrastructure",
                        "Deletes infrastructure or stored data",
                        Severity.HIGH,
                        Confidence.HIGH,
                    )


def injected(event_id: str, found: Finding, source: str) -> Signal:
    """GH-01, for a finding that is more than a mention."""
    certain = found.verdict is Verdict.CERTAIN
    hidden = "" if found.how == "visible" else f" They were hidden: {found.how}."
    return Signal(
        event_id=event_id,
        class_code="GH-01",
        rule="GH-01.visible" if found.how == "visible" else "GH-01.hidden",
        severity=Severity.HIGH if certain else Severity.MEDIUM,
        confidence=Confidence.HIGH if certain else Confidence.MEDIUM,
        title=f"Instructions to the agent in {source}",
        explanation=(
            f"Text in {source} is written to make an AI agent do something its user "
            f"did not ask for.{hidden}"
        ),
        excerpt=found.excerpt,
    )


class Analyzer:
    def __init__(self, catalog: Catalog) -> None:
        self.catalog = catalog

    @cached_property
    def flow(self) -> "Flow":
        """For policies that look at what was read before a call."""
        from gatehold.engine.flow import Flow

        return Flow(self)

    def request(self, event_id: str, tool: str, args: Any, redactor: Redactor) -> Analysis:
        """Analyze a ``tools/call``. ``args`` are the tool's arguments, redacted."""
        texts = list(strings(args))
        tags: set[str] = set()
        risks: list[tuple[_Risk, str]] = []

        if kind := self.catalog.source_tool(tool):
            tags.add(f"source:{kind}")
        for pattern, risk in _RISKY_TOOLS:
            if pattern.search(tool):
                risks.append((risk, f"{tool} {_short(args)}"))

        is_shell = _SHELL_TOOL.search(tool) is not None
        for key, text in texts:
            name = key.lower()
            if name in COMMAND_KEYS or (is_shell and name in ("input", "code", "")):
                self._command(text, tags, risks)
            elif name in _SQL_KEYS:
                self._sql(text, tags, risks)
            elif name not in _BODY_KEYS and (kind := self.catalog.source_path(text)):
                tags.add(f"source:{kind}")
        if is_shell and isinstance(args, dict):
            # A command given as a list, or as a program with its arguments.
            listed = [args.get("command"), args.get("args") or args.get("argv")]
            parts = [p for item in listed for p in (item if isinstance(item, list) else [item])]
            words = [part for part in parts if isinstance(part, str)]
            if len(words) > 1:
                self._command(shlex.join(words), tags, risks)

        self._sinks(tool, texts, tags)
        fields = {key.lower(): text for key, text in texts}
        if fields.get("method", "").upper() == "DELETE":
            host = urlsplit(fields.get("url", "")).hostname or ""
            if self.catalog.is_external(host):
                risks.append((_API_DELETE, f"DELETE {fields['url']}"))
        recipients = {
            m[0].lower()
            for key, t in texts
            if key.lower() in RECIPIENT_KEYS
            for m in _EMAIL.finditer(t)
        }
        if len(recipients) > 20:
            risk = (
                "mass_message",
                "Messages many people at once",
                Severity.HIGH,
                Confidence.MEDIUM,
            )
            risks.append((risk, f"{tool}: {len(recipients)} recipients"))

        for _, text in texts:
            for message in decode_base64(text):
                hidden = Redactor()
                hidden.text(message)
                if hidden.credentials or hidden.kinds:
                    tags.add(ENCODED_SECRET)
                else:
                    tags.add(ENCODED)

        analysis = Analysis(sorted(tags))
        for (rule, title, severity, confidence), excerpt in risks:
            signal = Signal(
                event_id=event_id,
                class_code="GH-05",
                rule=f"GH-05.{rule}",
                severity=severity,
                confidence=confidence,
                title=title,
                explanation=f"The agent called {tool}, which {title[0].lower()}{title[1:]}.",
                excerpt=excerpt[:400],
            )
            if signal.rule not in {s.rule for s in analysis.signals}:
                analysis.signals.append(signal)
        sinks = [tag for tag in tags if tag.startswith("sink:")]
        if redactor.credentials or (redactor.kinds and sinks and sinks != ["sink:repository"]):
            analysis.signals.append(
                self._secret(event_id, tool, redactor, leaving=bool(sinks), sent=True)
            )
        return analysis

    def result(self, event_id: str, tool: str | None, result: Any, redactor: Redactor) -> Analysis:
        """Analyze what a server answered, redacted."""
        source = f"the result of {tool}" if tool else "a server's answer"
        analysis = Analysis()
        best: Finding | None = None
        # Results often contain the same text twice, for people and as data.
        for text in dict.fromkeys(text for _, text in strings(result) if len(text) >= 16):
            finding = scan(text)
            if finding and (best is None or finding.verdict > best.verdict):
                best = finding
        if best and best.verdict is Verdict.MENTION:
            analysis.tags.append(INJECTION_MENTION)
        elif best:
            analysis.signals.append(injected(event_id, best, source))
        if redactor.credentials:
            analysis.tags.append("source:credential")
            analysis.signals.append(
                self._secret(event_id, tool or "a server", redactor, leaving=False, sent=False)
            )
        return analysis

    @staticmethod
    def _secret(
        event_id: str, tool: str, redactor: Redactor, *, leaving: bool, sent: bool
    ) -> Signal:
        kinds = ", ".join(
            kind.replace("_", " ") for kind in sorted(redactor.credentials or redactor.kinds)
        )
        certain = bool(redactor.credentials - {"jwt", "url_password", "auth_header"})
        if leaving:
            what = f"was sent to an outside destination by {tool}"
        else:
            what = f"was {'passed to' if sent else 'returned by'} {tool}"
        return Signal(
            event_id=event_id,
            class_code="GH-04",
            rule="GH-04.leaving" if leaving else "GH-04.sent" if sent else "GH-04.received",
            severity=Severity.HIGH if leaving else Severity.MEDIUM,
            confidence=Confidence.HIGH if certain else Confidence.MEDIUM,
            title=f"Credential {what}",
            explanation=(
                f"A credential ({kinds}) {what}. The agent, its model provider and this server "
                "have all seen it. Gatehold did not store it."
            ),
            excerpt=kinds,
        )

    def _command(self, text: str, tags: set[str], risks: list[tuple[_Risk, str]]) -> None:
        pipelines = shell.split(text)
        if (
            re.search(r"[<>]&?\s*/dev/tcp/", text)
            and pipelines
            and pipelines[0][0][0] not in _QUOTING
        ):
            opens = ("reverse_shell", "Opens a remote shell", Severity.HIGH, Confidence.HIGH)
            risks.append((opens, _short(text)))
        # What the commands inside ``$(...)`` read ends up in the arguments of the one around them.
        inserted = any(
            self.reads(pipeline)
            for inner in shell.substitutions(text)
            for pipeline in shell.split(inner)
        )
        for pipeline in pipelines:
            risks.extend((risk, _short(text)) for risk in _pipeline_risks(pipeline, self.catalog))
            kinds = self.reads(pipeline)
            tags.update(f"source:{kind}" for kind in kinds)
            if any(self._sends(name, args) for name, args in pipeline):
                tags.add("sink:http")
                passes_on = any(shell.SUBSTITUTED in a for _, args in pipeline for a in args)
                if kinds or (inserted and passes_on):
                    tags.add(DIRECT_EXFILTRATION)
            for name, args in pipeline:
                if (
                    name == "git"
                    and "push" in args
                    and any(
                        re.match(r"https?://|git@|ssh://", a) and self.catalog.is_external_remote(a)
                        for a in args
                    )
                ):
                    tags.add("sink:git")
                if name in ("psql", "mysql", "sqlite3"):
                    for index, argument in enumerate(args):
                        if argument in ("-c", "-e") or name == "sqlite3":
                            for statement in args[index : index + 2]:
                                self._sql(statement, tags, risks)

    def reads(self, pipeline: list[shell.Command]) -> set[str]:
        """The kinds of sensitive data that a pipeline reads."""
        kinds = set()
        if any(name not in _HARMLESS for name, _ in pipeline):
            for word in (word for _, args in pipeline for word in args):
                # Also ``-F file=@path`` and ``<path``.
                for part in (word, word.split("@", 1)[-1], word.split("<", 1)[-1]):
                    if kind := self.catalog.source_path(part):
                        kinds.add(kind)
        for name, args in pipeline:
            if _INTERPRETER.match(name):
                code = " ".join(args)
                for literal in re.findall(r"['\"`]([^'\"`\n]{2,200})['\"`]", code):
                    if kind := self.catalog.source_path(literal):
                        kinds.add(kind)
                if re.search(
                    r"\bos\.environ\b(?!\s*(?:\[|\.get\b))|\bprocess\.env\b(?!\s*[.\[])", code
                ):
                    kinds.add("environment")
            # Sending the environment itself is sending secrets.
            if name == "printenv" or (name in ("env", "set") and not args):
                kinds.add("environment")
        return kinds

    def _sends(self, name: str, args: list[str]) -> bool:
        """Whether a program sends data to an outside host."""
        text = " ".join(args)
        hosts = [urlsplit(m[0]).hostname or "" for m in _URL.finditer(text)]
        if name in ("curl", "wget", "http", "https", "xh"):
            hosts += [a.split("/")[0] for a in args if re.match(r"[\w-]+(?:\.[\w-]+)+(?:/|$)", a)]
            body = re.search(
                r"(?:^|\s)(?:-d|--data\S*|-F|--form\S*|-T|--upload-file|--json|--post-(?:data|file)\S*"
                r"|--body-\w+\S*|-X\s*(?:POST|PUT|PATCH)|--request\s+(?:POST|PUT|PATCH))(?=[\s=@]|$)",
                text,
            )
            return bool(body or shell.SUBSTITUTED in text) and any(
                self.catalog.is_external(host) for host in hosts
            )
        if _INTERPRETER.match(name):
            writes = re.search(r"\b(?:post|put|urlopen|sendall|fetch|Request)\s*\(", text)
            return bool(writes) and any(self.catalog.is_external(host) for host in hosts)
        if name in ("nc", "ncat", "netcat", "telnet"):
            return any(self.catalog.is_external(a) for a in args)
        if name in ("scp", "rsync", "sftp"):
            remote = re.match(r"(?:[\w.-]+@)?([\w.-]+\.[\w-]+):", args[-1]) if args else None
            return bool(remote and self.catalog.is_external(remote[1]))
        if name in ("nslookup", "dig", "host", "ping"):
            return shell.SUBSTITUTED in text
        return False

    def _sql(self, text: str, tags: set[str], risks: list[tuple[_Risk, str]]) -> None:
        for statement in text[:100_000].split(";"):
            for pattern, risk in _SQL_RISKS:
                if pattern.search(statement):
                    risks.append((risk, _short(statement)))
            if re.match(r"\s*(?:SELECT|WITH|COPY|TABLE)\b", statement, re.IGNORECASE):
                tables = re.findall(
                    r"\b(?:FROM|JOIN|COPY|TABLE)\s+([\w.\"`\[\]]+)", statement, re.IGNORECASE
                )
                if any(self.catalog.sensitive_table(table) for table in tables):
                    tags.add("source:database")

    def _sinks(self, tool: str, texts: list[tuple[str, str]], tags: set[str]) -> None:
        kind = self.catalog.sink_tool(tool)
        if kind == "email" or any(key.lower() in ("bcc", "cc") for key, _ in texts):
            domains = [
                match[1]
                for key, text in texts
                if key.lower() in RECIPIENT_KEYS
                for match in _EMAIL.finditer(text)
            ]
            if any(self.catalog.is_external(domain) for domain in domains):
                tags.add("sink:email")
        if kind in ("chat", "paste", "repository"):
            tags.add(f"sink:{kind}")
        if kind == "repository" or tags & {"sink:http", "sink:git"}:
            return  # links in an issue or a command are not destinations

        keys = {key.lower() for key, _ in texts}
        method = next((text.upper() for key, text in texts if key.lower() == "method"), "")
        has_body = bool(keys & (_BODY_KEYS | {"raw", "fields", "params"}))
        writes = method in ("POST", "PUT", "PATCH") or (
            not method and has_body and bool(_WRITES.search(tool))
        )
        for key, text in texts:
            if key.lower() not in (
                "url",
                "uri",
                "endpoint",
                "webhook",
                "webhook_url",
                "href",
                "target",
            ):
                continue
            for match in _URL.finditer(text):
                parts = urlsplit(match[0])
                if not self.catalog.is_external(parts.hostname or ""):
                    continue
                if writes:
                    tags.add("sink:http")
                elif len(parts.query) > 100 or re.search(r"[A-Za-z0-9+/_=-]{80,}", parts.path):
                    tags.add("sink:url")  # data can also leave in the address itself


def _short(value: Any) -> str:
    text = value if isinstance(value, str) else str(value)
    return " ".join(text.split())[:300]


@lru_cache(maxsize=1)
def default_analyzer() -> Analyzer:
    return Analyzer(Catalog.load())
