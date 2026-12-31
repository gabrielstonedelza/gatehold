"""Finds out where a tool call would send something.

Written to err towards "somewhere else": whatever cannot be recognised is reported as it is, so
that a policy with ``not_domain`` applies to it.
"""

import re
import unicodedata
from collections.abc import Iterator
from fnmatch import fnmatchcase
from typing import Any
from urllib.parse import urlsplit

from gatehold.engine.analyze import COMMAND_KEYS, RECIPIENT_KEYS, strings

_SEPARATORS = re.compile(r"[\s,;<>\"'()|]+")
_ADDRESS_KEYS = {"url", "uri", "endpoint", "webhook", "webhook_url", "href"}
_IN_COMMAND = re.compile(r"\w+://[^\s\"'`<>|;)]+|(?<![\w.-])[\w.-]+@[\w.-]+(?=:)")


def clean_host(host: str) -> str:
    # What browsers do with full-width letters and the dots of other scripts.
    return unicodedata.normalize("NFKC", host).replace("。", ".").lower().strip("[].")


def hosts(text: str, *, bare: bool = False) -> list[str]:
    """The hosts of all addresses in the text. With ``bare``, also of words that are not obviously
    an address, such as ``example.com/path`` or ``bob``."""
    found = []
    for token in _SEPARATORS.split(text):
        if "://" in token:
            try:
                # Browsers treat a backslash as a slash, which decides what the host is.
                host = urlsplit(token.replace("\\", "/")).hostname or ""
            except ValueError:
                host = token
        elif "@" in token:
            host = re.split(r"[/:?#\\]", token.rsplit("@", 1)[1])[0] or token
        elif bare:
            host = re.split(r"[/:?#\\]", token)[0]
        else:
            continue
        if host := clean_host(host):
            found.append(host)
    return found


def in_domains(host: str, domains: list[str]) -> bool:
    return any(fnmatchcase(host, domain.lower()) for domain in domains)


def destinations(arguments: Any) -> Iterator[str]:
    """The hosts that a call's arguments name as recipients, addresses, or in a command."""
    for key, text in strings(arguments):
        name = key.lower()
        if name in _ADDRESS_KEYS:
            yield from hosts(text, bare=True)
        elif name in RECIPIENT_KEYS:
            yield from hosts(text)
        elif name in COMMAND_KEYS:
            for match in _IN_COMMAND.finditer(text):
                yield from hosts(match[0])
