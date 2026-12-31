"""Addresses of repositories, taken apart and compared exactly. Looking for a text in them would
take ``https://evil.com/github.com/acme/x`` for one of ``github.com/acme``."""

import re
from collections.abc import Collection, Iterable
from typing import NamedTuple

_WEB = re.compile(r"(?P<scheme>https?|ssh|git\+ssh)://(?:[^@/\s]*@)?(?P<host>[^@/\s:]+)"
                  r"(?::(?P<port>\d{1,5}))?/(?P<path>\S+)", re.IGNORECASE)  # fmt: skip
_SHORT = re.compile(r"(?:[\w.-]+@)?(?P<host>[^@/\s:]+):(?!//)(?P<path>\S+)")
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*")
_NAME = re.compile(r"(?!\.{1,2}$)[\w.-]+", re.ASCII)
_PORTS = {"https": "443", "http": "80", "ssh": "22", "git+ssh": "22"}


class Repository(NamedTuple):
    host: str
    path: tuple[str, ...]
    """The owner, or groups, and the name."""

    def __str__(self) -> str:
        return "/".join((self.host, *self.path))


def parse(address: str, *, encrypted: bool = False) -> Repository | None:
    """None for whatever is no address, or could be understood in two ways. With ``encrypted``,
    also for ``http://``, where anybody in between can answer."""
    text = address.strip()
    port = None
    if match := _WEB.fullmatch(text):
        scheme = match["scheme"].lower()
        if encrypted and scheme == "http":
            return None
        port = match["port"] if match["port"] != _PORTS[scheme] else None
    elif "://" in text or not (match := _SHORT.fullmatch(text)):
        return None
    return _made(match["host"], port, match["path"])


def _made(host: str, port: str | None, path: str) -> Repository | None:
    host = host.lower().removesuffix(".")
    parts = path.lower().strip("/").removesuffix(".git").split("/")
    if not _HOST.fullmatch(host) or not all(map(_NAME.fullmatch, parts)):
        return None
    return Repository(f"{host}:{port}" if port else host, tuple(parts))


def listed(entry: str) -> Repository | None:
    """What a person wrote down: also without a scheme, and without the name of a repository."""
    text = entry.strip()
    if "://" in text:
        return parse(text) or _host_only(text.split("://", 1)[1])
    if "@" in text:
        return parse(text)
    host, _, path = text.partition("/")
    name, _, port = host.partition(":")
    if port and not port.isdecimal():
        return parse(text)
    if "." not in name and name != "localhost" and not port:
        return None
    return _made(name, port or None, path) if path.strip("/") else _host_only(host)


def _host_only(text: str) -> Repository | None:
    host = text.strip("/").lower()
    return Repository(host, ()) if _HOST.fullmatch(host.partition(":")[0]) else None


def belongs(address: str, entries: Iterable[str]) -> bool:
    """Whether a repository is one of these, or belongs to one of these owners or hosts."""
    found = parse(address)
    if found is None:
        return False
    return any(
        entry.host == found.host and entry.path == found.path[: len(entry.path)]
        for entry in map(listed, entries)
        if entry
    )


def is_private(address: str, private: Collection[str]) -> bool:
    """Whether a person listed exactly this one."""
    found = parse(address, encrypted=True)
    return found is not None and len(found.path) >= 2 and str(found) in private


RUNS = re.compile(
    r"(?:^|/)(?:\.github/(?:workflows|actions)/|\.gitlab-ci|\.gitlab/|\.circleci/|\.buildkite/"
    r"|\.woodpecker|\.drone\.ya?ml|\.travis\.ya?ml|\.gitea/|\.forgejo/|Jenkinsfile"
    r"|azure-pipelines|\.azure-pipelines|bitbucket-pipelines|appveyor\.ya?ml|\.gitmodules$)",
    re.IGNORECASE,
)
"""Files that a code host runs by itself. They can send anything on."""
