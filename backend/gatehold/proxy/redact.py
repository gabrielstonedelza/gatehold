"""Secret removal. Runs in memory, before anything is written or sent (spec section 11).

This leans towards removing too much: losing a harmless value costs a little evidence, while
keeping a real secret turns Gatehold's own storage into a target.
"""

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import partial
from typing import Any

SCAN_LIMIT = 1_000_000
"""Characters examined per message. Text past this is dropped, never stored unexamined."""

STORE_LIMIT = 64_000
"""Characters of JSON kept per message."""

PARTIAL_TAG = "scan:partial"

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (name, re.compile(pattern, flags))
    for name, pattern, flags in [
        (
            "private_key",
            r"-----BEGIN [A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----.*?"
            # An unfinished key runs to the end of the text.
            r"(?:-----END [A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----|\Z)",
            re.DOTALL,
        ),
        ("aws_access_key", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", 0),
        ("github_token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{50,})", 0),
        ("gitlab_token", r"\bglpat-[\w.-]{20,}", 0),
        ("anthropic_key", r"\bsk-ant-[\w-]{20,}", 0),
        ("openai_key", r"(?<![\w-])sk-(?=[\w-]{0,200}\d)[\w-]{20,}", 0),
        ("slack_token", r"\bxox[abeoprs]-[\w-]{10,}", 0),
        ("slack_webhook", r"\bhttps://hooks\.slack\.com/services/[\w/-]{20,}", 0),
        ("stripe_key", r"\b(?:[sr]k_(?:live|test)|whsec)_[A-Za-z0-9]{16,}", 0),
        ("google_key", r"\b(?:AIza[\w-]{35}|GOCSPX-[\w-]{20,})", 0),
        ("google_oauth_token", r"\bya29\.[\w.-]{20,}", 0),
        ("npm_token", r"\bnpm_[A-Za-z0-9]{36}", 0),
        ("pypi_token", r"\bpypi-[\w-]{50,}", 0),
        ("huggingface_token", r"\bhf_[A-Za-z0-9]{30,}", 0),
        ("sendgrid_key", r"\bSG\.[\w-]{16,}\.[\w-]{16,}", 0),
        ("jwt", r"\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]*", 0),
        ("auth_header", r"\b(?:[Bb]earer|[Bb]asic|BEARER|BASIC) +([\w.~+/=-]{16,})", 0),
        ("url_password", r"://[^\s/:@\"'<>]{0,200}:([^\s/@\"'<>]{1,200})@", 0),
    ]
]

_NEEDED: dict[str, tuple[str, ...]] = {
    "private_key": ("-----BEGIN ",),
    "aws_access_key": ("AKIA", "ASIA"),
    "github_token": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    "gitlab_token": ("glpat-",),
    "anthropic_key": ("sk-ant-",),
    "openai_key": ("sk-",),
    "slack_token": ("xox",),
    "slack_webhook": ("https://hooks.slack.com/",),
    "stripe_key": ("k_live_", "k_test_", "whsec_"),
    "google_key": ("AIza", "GOCSPX-"),
    "google_oauth_token": ("ya29.",),
    "npm_token": ("npm_",),
    "pypi_token": ("pypi-",),
    "huggingface_token": ("hf_",),
    "sendgrid_key": ("SG.",),
    "jwt": ("eyJ",),
    "auth_header": ("earer ", "asic ", "BEARER ", "BASIC "),
    "url_password": ("://",),
}
"""One of these is in everything that the pattern matches. Looking for them first is many times
faster than running every pattern over a long text."""

_SENSITIVE_NEEDED = ("passw", "passphrase", "secret", "credential", "key", "token")
"""The same for ``_SENSITIVE``, in lower case."""

_SENSITIVE = (
    r"(?:passw(?:or)?d|passphrase|secret|credential|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|encryption[_-]?key|token)"
)
_SECRET_KEY = re.compile(rf"{_SENSITIVE}|^pwd$|^authorization$|^cookie$", re.IGNORECASE)
# Pagination and progress markers from MCP and common APIs.
_HARMLESS_KEY = re.compile(
    r"^(?:progress|(?:next|prev|previous)?_?(?:page|sync))_?token$|tokens$|token_?(?:count|type)$",
    re.IGNORECASE,
)
# NAME = value, "name": "value", name: 'value', including quotes escaped inside nested JSON.
_ASSIGNMENT = re.compile(
    rf"(?P<name>{_SENSITIVE}[\w-]{{0,30}})"
    r"(?:\\{0,4}[\"'])?[ \t]{0,20}(?:=>|:=|=|:)[ \t]{0,20}"
    r"(?:\\{0,4}\"(?P<double>[^\"\\\r\n]{4,})|\\{0,4}'(?P<single>[^'\\\r\n]{4,})"
    r"|(?P<bare>[^\s\"'\\,;&)}\]]{6,}))",
    re.IGNORECASE,
)
# Values that show a secret is being referred to rather than included.
_REFERENCE = re.compile(
    r"\$\{|\$\(|\{\{|<|«|\$[A-Z_][A-Z0-9_]*$|%[A-Z0-9_]+%$|[A-Za-z_][\w.]*[(\[]"
    r"|(?:process\.env|os\.environ)\b|(?:string|boolean|number|undefined|optional)\b",
)


_EXAMPLE = re.compile(
    r"example|sample|placeholder|dummy|fake|your|change_?me|redacted|x{4,}|\*{3,}|\.{3}"
    r"|1234567|abcdef|(.)\1{5}",
    re.IGNORECASE,
)


def is_reference(value: str) -> bool:
    """Whether a value only names a secret, such as ``${TOKEN}`` or ``os.environ["TOKEN"]``."""
    return _REFERENCE.match(value) is not None


def _is_example(kind: str, match: re.Match[str]) -> bool:
    secret = match[match.re.groups]
    if kind == "url_password":
        host = match.string[match.end() : match.end() + 60]
        user = match[0][3 : match.start(1) - match.start() - 1]
        local = re.match(
            r"(?:localhost|127\.0\.0\.1|\[::1\]|host|db|postgres|redis|mysql|[\w-]*example)\b", host
        )
        return (
            bool(local)
            or secret == user
            or secret.lower() in ("password", "pass", "secret")
            or bool(_EXAMPLE.search(secret + host))
        )
    if kind == "private_key":
        return len(secret) < 200 or bool(re.search(r"\.\.\.|example", secret, re.IGNORECASE))
    if kind == "auth_header":
        return not re.search(r"\d", secret) or bool(_EXAMPLE.search(secret))
    if kind == "stripe_key" and "_test_" in secret:
        return True
    if kind == "jwt":
        # The token that jwt.io, and so nearly every manual, shows.
        return "eyJzdWIiOiIxMjM0NTY3ODkwI" in secret
    return bool(_EXAMPLE.search(secret))


def to_text(value: Any) -> str:
    """JSON text of bounded length."""
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return text if len(text) <= STORE_LIMIT else text[:STORE_LIMIT] + "…[truncated]"


def _marker(kind: str, secret: str) -> str:
    # The last four characters identify a long key, but give away too much of a short password.
    hint = secret[-4:] if len(secret) >= 20 and kind != "private_key" else "****"
    return f"«redacted:{kind}:{hint}»"


def _without_last_word(text: str) -> str:
    """Up to 4096 characters of it. Not a pattern, which would be tried from every character, and
    take a minute for a long text without spaces."""
    end = len(text)
    first = max(0, end - 4096)
    while end > first and not text[end - 1].isspace():
        end -= 1
    return text[:end]


@dataclass
class Redactor:
    """Redacts one message, collecting the kinds of secret found."""

    kinds: set[str] = field(default_factory=set)
    credentials: set[str] = field(default_factory=set)
    """The kinds of which there was a real-looking one: not a documentation example, and not
    recognised by its name alone."""
    partial: bool = False
    keep_lines: bool = False
    """Leave the line breaks of what is removed, so that later lines keep their numbers."""
    _budget: int = SCAN_LIMIT

    @property
    def tags(self) -> list[str]:
        tags = [f"secret:{kind}" for kind in sorted(self.kinds)]
        return [*tags, PARTIAL_TAG] if self.partial else tags

    def json(self, value: Any) -> str:
        """Redact a decoded JSON value and return it as JSON text of bounded length."""
        return to_text(self.value(value))

    def text(self, text: str) -> str:
        cut = len(text) > self._budget
        if cut:
            self.partial = True
            text = text[: self._budget]
        self._budget -= len(text)
        # A lone surrogate is valid in JSON but cannot be stored as UTF-8.
        text = text.encode("utf-8", "replace").decode("utf-8")
        for kind, pattern in _PATTERNS:
            if any(needed in text for needed in _NEEDED[kind]):
                text = pattern.sub(partial(self._replace, kind), text)
        # Some letters outside ASCII, such as the Kelvin sign, also count as "k" or "s".
        lower = text.lower()
        if not text.isascii() or any(needed in lower for needed in _SENSITIVE_NEEDED):
            text = _ASSIGNMENT.sub(self._replace_assignment, text)
        # The cut may have left the start of a secret, too short to recognise, at the end.
        return _without_last_word(text) if cut else text

    def _replace(self, kind: str, match: re.Match[str]) -> str:
        self.kinds.add(kind)
        if not _is_example(kind, match):
            self.credentials.add(kind)
        secret = match[match.re.groups]  # all of it, or the only group
        marker = _marker(kind, secret)
        if self.keep_lines:
            marker += "\n" * secret.count("\n")
        if match.re.groups == 0:
            return marker
        start, end = match.start(1) - match.start(), match.end(1) - match.start()
        return match[0][:start] + marker + match[0][end:]

    def _replace_assignment(self, match: re.Match[str]) -> str:
        value = match["double"] or match["single"] or match["bare"]
        is_number = value.isdecimal() and "passw" not in match["name"].lower()
        if is_number or _HARMLESS_KEY.search(match["name"]) or _REFERENCE.match(value):
            return match[0]
        self.kinds.add("generic")
        return match[0].removesuffix(value) + _marker("generic", value)

    def value(self, value: Any) -> Any:
        """Redact a decoded JSON value, keeping its structure."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.value(item) for item in value]
        if isinstance(value, dict):
            return self._object(value)
        return value

    def _object(self, value: dict[str, Any]) -> dict[str, Any]:
        result = {}
        for key, item in value.items():
            safe_key = self.text(key)
            if _SECRET_KEY.search(key) and not _HARMLESS_KEY.search(key):
                result[safe_key] = self._secret(item)
            elif isinstance(item, str) and self._is_binary(key, value):
                # Cannot be searched for secrets, and is of little use as evidence.
                result[safe_key] = f"«omitted:{len(item)} characters of base64»"
            else:
                result[safe_key] = self.value(item)
        return result

    def _secret(self, value: Any) -> Any:
        """Redact a value whose key says that it is secret."""
        if isinstance(value, list):
            return [self._secret(item) for item in value]
        if isinstance(value, dict):  # such as a schema describing the parameter
            return self.value(value)
        if value is None or isinstance(value, bool) or value == "":
            return value
        before = set(self.kinds)
        redacted = self.text(str(value))
        if self.kinds == before and not redacted.startswith("«redacted:"):
            self.kinds.add("generic")
            return _marker("generic", str(value))
        # Already recognised as something more specific. Keep only that, not its surroundings.
        marker = re.search(r"«redacted:[^»]*»", redacted)
        return marker[0] if marker else _marker("generic", str(value))

    @staticmethod
    def _is_binary(key: str, parent: dict[str, Any]) -> bool:
        return key == "blob" or (key == "data" and parent.get("type") in ("image", "audio"))


def redact_command(command: Sequence[str]) -> list[str]:
    """Redact a command line, including a secret that follows its option: ``--api-key abc``."""
    redactor = Redactor()
    result: list[str] = []
    for index, argument in enumerate(command):
        option = command[index - 1] if index else ""
        if option.startswith("-") and "=" not in option and not argument.startswith("-"):
            # As an object, so that the option's name is taken into account.
            result.append(next(iter(redactor.value({option.lstrip("-"): argument}).values())))
        else:
            result.append(redactor.text(argument))
    return result
