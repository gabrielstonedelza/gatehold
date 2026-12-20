"""GH-13: what manifests and lockfiles say about where packages come from. Whether a package is what
it seems is asked elsewhere (``gatehold.codeguard.packages``)."""

import re
from collections.abc import Iterator

from gatehold.codeguard.content.change import Change, near
from gatehold.codeguard.rules import Action, Found, Rule

_SUPPLY = ("T1195.001", "T1195.002")
REGISTRY = Rule(
    "GH-13.registry", Action.BLOCK, "high", "high", "Packages come from another registry",
    "Use the registry that the project used until now.", ("CWE-829",), _SUPPLY, people=True,
)  # fmt: skip
SOURCE = Rule(
    "GH-13.source", Action.APPROVE, "medium", "high", "A package that comes from no registry",
    "Use a released version from the registry.", ("CWE-829", "CWE-494"), _SUPPLY, people=True,
)  # fmt: skip
INTEGRITY = Rule(
    "GH-13.integrity", Action.APPROVE, "high", "medium", "The same package with other contents",
    "Make the lockfile again with the package manager, and compare.",
    ("CWE-494",), _SUPPLY, people=True,
)  # fmt: skip
RULES = (REGISTRY, SOURCE, INTEGRITY)

LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
    "poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock",
}  # fmt: skip
_OFFICIAL = re.compile(
    r"https?://(?:registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org|(?:files|test-files)\.pythonhosted\.org|registry\.npmjs\.com|pypi\.python\.org)(?:[/:\"'\s]|$)"
)
_REGISTRY_KEY = re.compile(
    r"(?:^|[\s:\"'@\w/.-])(?:registry|npmRegistryServer|index-url|index_url|extra-index-url|extra_index_url|find-links|--registry|--index-url|--extra-index-url|-i|registry-url|npmScopes|PIP_(?:EXTRA_)?INDEX_URL|UV_(?:DEFAULT_|EXTRA_)?INDEX(?:_URL)?|NPM_CONFIG_REGISTRY|npm_config_registry)\b[\"']?\s*[=:\s]\s*[\"']?(https?://[^\s\"']+)",
)
_INDEX_TABLE = re.compile(r"^\s*url\s*=\s*[\"'](https?://[^\"']+)")
_REGISTRY_FILES = {
    ".npmrc", ".yarnrc", ".yarnrc.yml", "pip.conf", "pip.ini", "uv.toml", ".pypirc", "bunfig.toml",
}  # fmt: skip
_SOURCE = re.compile(
    r"[\"'\s@=](?:git\+(?:https?|ssh|file)://|git://|git@[\w.-]+:|github:[\w.-]+/|gitlab:|bitbucket:|https?://[^\s\"']+\.(?:tgz|tar\.gz|zip|whl)\b|https?://(?:codeload\.)?github\.com/[\w.-]+/[\w.-]+(?:\.git|/archive|/tarball))"
    r"|^\s*[\"'][@\w./-]+[\"']\s*:\s*[\"'][\w.-]+/[\w.-]+(?:#[\w./-]+)?[\"']\s*,?\s*$"
)
_LOCK_SOURCE = re.compile(
    r"(?:[\"']?(?:resolved|tarball)[\"']?\s*:?\s*|^\s*url\s*=\s*|\{\s*url\s*=\s*|registry\s*=\s*)"
    r"[\"']?(https?://[^\s\"'#}]+)"
)
_HASH = re.compile(
    r"(?:[\"']?integrity[\"']?\s*:?\s*[\"']?|hash\s*=\s*[\"']|[\"'](?=sha256:))(sha(?:1|256|384|512)[-:][A-Za-z0-9+/=]+)"
)
_LOCK_FILE_NAME = re.compile(r"file\s*=\s*\"([^\"]+)\"|url\s*=\s*\"([^\"]+)\"")


def is_manifest(name: str) -> bool:
    """By its normalized path: a file that lists what a project uses."""
    base = name.rpartition("/")[2]
    return base in ("package.json", "pyproject.toml", "pipfile", "setup.py", "setup.cfg") or bool(
        re.fullmatch(r"(?:requirements|constraints)[\w.-]*\.(?:txt|in)", base)
        or re.search(r"(?:^|/)requirements/[^/]+\.(?:txt|in)$", name)
    )


def _host(url: str) -> str:
    return url.split("://", 1)[-1].split("/", 1)[0].rpartition("@")[2].lower()


def check_manifests(change: Change) -> Iterator[Found]:
    base = change.base
    removed_rows = [row for rows in change.removed for row in rows]
    removed = "\n".join(row.text for row in removed_rows)
    if base in LOCKFILES:
        yield from _lockfile(change, removed)
        return
    settings = base in _REGISTRY_FILES
    manifest = is_manifest(change.name)
    if not (settings or manifest or change.language == "shell" or "dockerfile" in base):
        return
    known = {
        *change.known_domains,
        *(_host(u) for u in re.findall(r"https?://[^\s\"']+", change.before or removed)),
    }
    for block, i, row in change.added():
        code = row.code
        match = _REGISTRY_KEY.search(code)
        if match is None and base in ("pyproject.toml", "pipfile", "uv.toml"):
            found = _INDEX_TABLE.match(code)
            match = found if found and re.search(r"index|source", near(block, i, 4, 0)) else None
        if match and not _OFFICIAL.match(match[1] + "/") and _host(match[1]) not in known:
            if not re.match(r"(?:localhost|127\.)", _host(match[1])):
                yield change.found(
                    REGISTRY,
                    f"line {row.number} takes packages from {_host(match[1])}",
                    row,
                    about=_host(match[1]),
                )
                continue
        if (
            manifest
            and _SOURCE.search(code)
            and not re.search(
                r"[\"'](?:url|homepage|repository|bugs|type|directory|documentation|source|changelog|issues|tracker|funding|license)\w*[\"']?\s*[:=]",
                code,
                re.IGNORECASE,
            )
        ):
            if not any(_SOURCE.search(old.code) for old in removed_rows):
                yield change.found(
                    SOURCE, f"line {row.number} takes a package from an address", row
                )


def _lockfile(change: Change, removed: str) -> Iterator[Found]:
    known = {_host(u) for u in re.findall(r"https?://[^\s\"'#}]+", change.before or "")} or {
        _host(u) for u in _LOCK_SOURCE.findall(removed)
    }
    reported = False
    for _, _, row in change.added():
        if match := _LOCK_SOURCE.search(row.text):
            host = _host(match[1])
            if not _OFFICIAL.match(match[1]) and host not in known and not reported:
                reported = True
                yield change.found(
                    REGISTRY, f"line {row.number} takes a package from {host}", row, about=host
                )
    for hunk in change.diff.hunks:
        lines = hunk.lines
        for i, line in enumerate(lines):
            new = _HASH.search(line.text) if line.mark == "+" else None
            if new is None:
                continue
            around = lines[max(0, i - 6) : i + 7]
            old = [m for one in around if one.mark == "-" and (m := _HASH.search(one.text))]
            if not old or any(m[1] == new[1] for m in old):
                continue
            names = _LOCK_FILE_NAME.search(line.text)
            if names:  # the name of the file says which version it is
                name = next(filter(None, names.groups()))
                same = any(one.mark == "-" and name in one.text for one in around)
            else:
                # Both belong to a version that stays as it is.
                same = not any(
                    one.mark != " "
                    and re.search(
                        r"[\"']?version[\"']?\s*[:=]?\s*[\"']?\d|resolved|^[+\s]*[\"']?/?@?[\w./@-]+@\S+:",
                        one.text,
                    )
                    for one in around
                )
                same = same and any(re.search(r"version|resolution", one.text) for one in around)
            if same:
                yield change.found(
                    INTEGRITY,
                    f"line {line.new} has other contents for the same version",
                    *[row for _, _, row in change.added() if row.number == line.new],
                )
                return
