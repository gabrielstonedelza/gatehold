"""GH-13: whether the packages that a change or a command adds are what they seem (addendum 02,
section 4.2). Asks the registries and osv.dev, and tells them nothing but the name and version of
a package. Names that are marked private are never asked for.
"""

import gzip
import json
import re
import tomllib
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from fnmatch import fnmatchcase
from functools import lru_cache
from importlib.resources import files
from typing import Any, Literal
from urllib.parse import quote

import httpx2

from gatehold import __version__
from gatehold.codeguard.commands import runs
from gatehold.codeguard.content.change import Change
from gatehold.codeguard.content.manifests import REGISTRY, SOURCE, is_manifest
from gatehold.codeguard.rules import Action, Found, Rule

type Ecosystem = Literal["npm", "PyPI"]

NEW = timedelta(days=30)
ESTABLISHED = timedelta(days=730)
FEW_DOWNLOADS = 100
"""A week."""
MANY_DOWNLOADS = 5_000
MOST = 60
"""Packages that are asked for at once. The others count as not checked."""
MAX_ANSWER = 12_000_000
TIMEOUT_S = 3.0
LONGEST_S = 5.0
"""For all of them. A hook waits for this, and an agent for the hook."""

_SUPPLY = ("T1195.001", "T1195.002")
MISSING = Rule(
    "GH-13.missing", Action.BLOCK, "high", "high", "A package that does not exist",
    "Look up the real name of the package. Anyone could publish something under this one.",
    ("CWE-1357",), _SUPPLY, always=True, people=True,
)  # fmt: skip
MALICIOUS = Rule(
    "GH-13.malicious", Action.BLOCK, "critical", "high", "A package that is known to be malicious",
    "Do not install it. Where it was installed, treat the computer as taken over.",
    ("CWE-506",), _SUPPLY, always=True, people=True,
)  # fmt: skip
LOOK_ALIKE = Rule(
    "GH-13.look_alike", Action.BLOCK, "high", "medium", "A package named almost like a popular one",
    "Check the spelling.", ("CWE-1357",), _SUPPLY, people=True,
)  # fmt: skip
INSTALL_SCRIPT = Rule(
    "GH-13.install_script", Action.BLOCK, "medium", "medium",
    "A little-known package that runs a script when installed",
    "Use a package without one, or have a person read the script.", ("CWE-829",), _SUPPLY,
    people=True,
)  # fmt: skip
YOUNG = Rule(
    "GH-13.young", Action.APPROVE, "medium", "medium", "A package that hardly anybody uses yet",
    "Use a package that has been around for longer.", ("CWE-1357",), _SUPPLY, people=True,
)  # fmt: skip
UNCHECKED = Rule(
    "GH-13.unchecked", Action.APPROVE, "low", "high", "A package that could not be checked",
    "Use a well-known package, or have a person check this one.", ("CWE-1357",), _SUPPLY,
    people=True,
)  # fmt: skip
RULES = (MISSING, MALICIOUS, LOOK_ALIKE, INSTALL_SCRIPT, YOUNG, UNCHECKED)


@dataclass(frozen=True, slots=True)
class Package:
    ecosystem: Ecosystem
    name: str
    version: str | None = None
    """If one is named, also as the lowest of a range."""


@dataclass(frozen=True, slots=True)
class Checked:
    """What the registries say."""

    reached: bool = False
    exists: bool = True
    created: datetime | None = None
    downloads: int | None = None
    """In the last week. Only npm says so."""
    install_script: bool = False
    advisory: str | None = None
    """Of osv.dev, if the package or this version of it is malicious."""

    def to_json(self) -> dict[str, Any]:
        return {**asdict(self), "created": self.created.isoformat() if self.created else None}

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> "Checked":
        created = data["created"]
        return cls(**{**data, "created": datetime.fromisoformat(created) if created else None})


# --- Which packages

_NPM_NAME = re.compile(r"(?:@[a-z0-9~-][\w.~-]*/)?[a-z0-9~_-][\w.~-]*", re.IGNORECASE)
_PIP = re.compile(r"^\s*([A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*)$")
_VERSION = re.compile(r"\d[\w.+-]*")
_NPM_SECTIONS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")


def normal(ecosystem: Ecosystem, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name


def npm_package(name: str, wanted: str = "") -> Package | None:
    """Nothing for what does not come from the registry."""
    if alias := re.match(r"npm:((?:@[^/@]+/)?[^@]+)(?:@(.*))?$", wanted):
        name, wanted = alias[1], alias[2] or ""
    if (
        re.match(
            r"(?:file|link|workspace|portal|patch|git|https?|github|gitlab|bitbucket)\b.*:", wanted
        )
        or "/" in wanted
    ):
        return None
    if not _NPM_NAME.fullmatch(name) or len(name) > 214:
        return None
    version = _VERSION.search(wanted)
    return Package("npm", name, version[0] if version else None)


def pip_package(text: str) -> Package | None:
    text = re.split(r"\s+#|;", text, maxsplit=1)[0].strip()
    match = _PIP.match(text)
    if not match or (match[2] and not re.match(r"[=<>!~(^*]", match[2])):
        return None
    version = _VERSION.search(match[2])
    return Package("PyPI", normal("PyPI", match[1]), version[0] if version else None)


def _from_package_json(data: Any) -> Iterator[Package]:
    if not isinstance(data, dict):
        return
    for section in _NPM_SECTIONS:
        wanted = data.get(section)
        if isinstance(wanted, dict):
            for name, version in wanted.items():
                if isinstance(version, str) and (one := npm_package(name, version)):
                    yield one


def _texts(value: Any) -> Iterator[str]:
    if isinstance(value, list):
        yield from (one for one in value if isinstance(one, str))


def _from_toml(data: dict[str, Any]) -> Iterator[Package]:
    project, tool = data.get("project") or {}, data.get("tool") or {}
    groups = [project.get("dependencies"), (data.get("build-system") or {}).get("requires")]
    groups += (project.get("optional-dependencies") or {}).values()
    groups += (data.get("dependency-groups") or {}).values()
    groups.append((tool.get("uv") or {}).get("dev-dependencies"))
    for group in groups:
        for text in _texts(group):
            if one := pip_package(text):
                yield one
    poetry = tool.get("poetry") or {}
    tables = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
    tables += [group.get("dependencies") for group in (poetry.get("group") or {}).values()]
    tables += [data.get("packages"), data.get("dev-packages")]  # Pipfile
    for table in tables:
        for name, wanted in (table or {}).items():
            if name.lower() == "python":
                continue
            if isinstance(wanted, dict):
                if {"path", "git", "url", "file"} & wanted.keys():
                    continue
                wanted = wanted.get("version", "")
            if isinstance(wanted, str) and (
                one := pip_package(f"{name}{'' if wanted in ('', '*') else '==' + wanted}")
            ):
                yield one


def _in_file(base: str, text: str) -> set[Package] | None:
    """Nothing if it cannot be read."""
    try:
        if base == "package.json":
            return set(_from_package_json(json.loads(text)))
        if base in ("pyproject.toml", "pipfile"):
            return set(_from_toml(tomllib.loads(text)))
    except (ValueError, AttributeError, TypeError, RecursionError):
        return None
    if base.endswith((".txt", ".in")):
        lines = re.sub(r"\\\n", " ", text).split("\n")
        return {
            one
            for line in lines
            if not line.lstrip().startswith(("-", "#")) and (one := pip_package(line))
        }
    return None


_JSON_LINE = re.compile(r'^\s*"([^"]+)"\s*:\s*"([^"]*)"\s*,?\s*$')
_NOT_PACKAGES = {
    "name", "version", "description", "main", "module", "types", "type", "license", "author",
    "homepage", "node", "npm", "yarn", "pnpm", "packagemanager", "engines", "url", "directory",
    "email", "test", "build", "start", "lint", "format", "dev", "prepare", "postinstall",
}  # fmt: skip
_QUOTED = re.compile(r'^\s*["\']([^"\']+)["\']\s*,?\s*(?:#.*)?$')


def _in_line(base: str, line: str) -> Package | None:
    """Where only some lines of a file are known, as in a commit."""
    if base == "package.json":
        match = _JSON_LINE.match(line)
        if (
            match
            and match[1].lower() not in _NOT_PACKAGES
            and re.match(r"(?:[\^~>=<v ]*\d|\*$|latest$|npm:)", match[2])
        ):
            return npm_package(match[1], match[2])
        return None
    if base in ("pyproject.toml", "setup.py", "setup.cfg", "pipfile"):
        match = _QUOTED.match(line)
        # Without a version, it could be a list of anything.
        if match and re.search(r"[=<>~]=?\s*\d", match[1]):
            return pip_package(match[1])
        return None
    return None if line.lstrip().startswith(("-", "#")) else pip_package(line)


def added_by(change: Change) -> dict[Package, int | None]:
    """The packages that were not in the file before, with their lines."""
    if not is_manifest(change.name) or change.diff.kind == "deleted":
        return {}
    base = change.base
    rows = [row for _, _, row in change.added()]
    known: set[str]
    new = _in_file(base, change.after) if change.after is not None else None
    old = _in_file(base, change.before) if change.before else set[Package]()
    if new is not None and old is not None:
        known = {one.name for one in old}
        found = {one for one in new if one.name not in known}
        lines = {
            one: next(
                (
                    row.number
                    for row in rows
                    if one.name.lower() in re.sub(r"[_.]", "-", row.text.lower())
                    or one.name in row.text
                ),
                None,
            )
            for one in found
        }
        return dict(sorted(lines.items(), key=lambda item: item[0].name))
    known = {
        one.name for group in change.removed for row in group if (one := _in_line(base, row.text))
    }
    return {
        one: row.number
        for row in rows
        if (one := _in_line(base, row.text)) and one.name not in known
    }


# --- From commands

_WITH_VALUE = {
    "-r", "-c", "-i", "-f", "-t", "-e", "-p", "-w", "-G", "-C", "--index-url", "--extra-index-url",
    "--find-links", "--target", "--python", "--editable", "--requirement", "--constraint",
    "--registry", "--prefix", "--workspace", "--tag", "--group", "--extra", "--index",
    "--default-index", "--package", "--source", "--filter", "--dir", "--cwd", "--python-version",
    "--platform", "--root", "--cache-dir", "--trusted-host", "--optional",
}  # fmt: skip
_NPM = {
    "npm": {"install", "i", "add", "in", "ins", "isntall", "install-test", "it"},
    "pnpm": {"add", "install", "i", "dlx"}, "yarn": {"add", "dlx"},
    "bun": {"add", "install", "i", "a", "x"},
}  # fmt: skip
_ADDRESS = re.compile(
    r"^(?:https?://|git\+|git://|git@|ssh://|github:|gitlab:|bitbucket:)|@\s*(?:git\+|https?://)"
)
_INDEXES = {"--registry", "--index-url", "-i", "--extra-index-url", "--default-index", "--index"}
_OFFICIAL = re.compile(
    r"^https?://(?:registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org)(?:/|$)"
)


def _wanted(name: str, arguments: list[str]) -> tuple[Ecosystem, list[str]] | None:
    """What an installer is given after its command."""
    words = [word for word in arguments if word]
    plain = [word for word in words if not word.startswith("-")]
    if name in _NPM:
        for i, word in enumerate(words):
            if word in _NPM[name]:
                return "npm", words[i + 1 :]
            if word == "global" and name == "yarn":
                continue
        return None
    if name in ("npx", "bunx", "pnpx"):
        return ("npm", _first(words)) if plain else None
    if re.fullmatch(r"pip[\d.]*", name) and plain[:1] == ["install"]:
        return "PyPI", words[words.index("install") + 1 :]
    if re.fullmatch(r"python[\d.]*", name) and words[:2] == ["-m", "pip"]:
        return _wanted("pip", words[2:])
    if name == "uv":
        if plain[:1] == ["pip"]:
            return _wanted("pip", words[words.index("pip") + 1 :])
        if plain[:2] in (["tool", "install"], ["tool", "run"]):
            return "PyPI", _first(words[words.index(plain[1]) + 1 :])
        return ("PyPI", words[words.index("add") + 1 :]) if plain[:1] == ["add"] else None
    if name == "uvx":
        return "PyPI", _first(words)
    if name == "pipx" and plain[:1] in (["install"], ["run"]):
        return "PyPI", _first(words[words.index(plain[0]) + 1 :])
    if name in ("poetry", "pdm", "pipenv") and plain[:1] in (["add"], ["install"]):
        return "PyPI", words[words.index(plain[0]) + 1 :]
    return None


def _first(words: list[str]) -> list[str]:
    """Programs that run a package: only the first word is one."""
    kept = []
    rest = iter(words)
    for word in rest:
        if word in ("-p", "--package", "--from", "--with"):
            kept.append(next(rest, ""))
        elif word in _WITH_VALUE:
            next(rest, "")
        elif not word.startswith("-"):
            return kept or [word]
    return kept


@dataclass(slots=True)
class Installs:
    packages: list[Package] = field(default_factory=list)
    found: list[Found] = field(default_factory=list)
    """What is wrong without asking anybody."""


def in_command(text: str, cwd: str, home: str | None) -> Installs:
    """What a shell command installs."""
    result = Installs()
    for run in runs(text, cwd, home):
        for name, value in run.settings.items():
            if (
                re.search(r"INDEX|REGISTRY", name, re.IGNORECASE)
                and value.startswith("http")
                and not _OFFICIAL.match(value)
                and _wanted(run.name, run.arguments)
            ):
                result.found.append(_other_index(value))
        wanted = _wanted(run.name, run.arguments)
        if wanted is None:
            continue
        ecosystem, words = wanted
        rest = iter(words)
        for word in rest:
            option, _, value = word.partition("=")
            if word.startswith("-"):
                if option in _WITH_VALUE and not value:
                    value = next(rest, "")
                if option in _INDEXES and value.startswith("http") and not _OFFICIAL.match(value):
                    result.found.append(_other_index(value))
                if option in ("-e", "--editable") and _ADDRESS.search(value):
                    result.found.append(_from_address(value))
                continue
            if _ADDRESS.search(word):
                result.found.append(_from_address(word))
            elif not word.startswith((".", "/", "~", "$")) and not word.endswith(
                (".whl", ".tgz", ".gz")
            ):
                if ecosystem == "npm":
                    at = word.rfind("@")
                    name, version = (word[:at], word[at + 1 :]) if at > 0 else (word, "")
                    one = npm_package(name, version)
                else:
                    one = pip_package(re.sub(r"@(?=[\d^~v]|latest)", "==", word))
                if one and one not in result.packages:
                    result.packages.append(one)
    return result


def _host(url: str) -> str:
    rest = re.sub(r"^\W*(?:git\+)?(?:\w+://)?", "", url.partition("://")[2] or url)
    return re.split(r"[/:?#]", rest.rpartition("@")[2] or rest)[0][:200]


def _other_index(url: str) -> Found:
    return Found(REGISTRY, f"it takes packages from {_host(url)}", _host(url))


def _from_address(word: str) -> Found:
    return Found(
        SOURCE, f"it installs a package from {_host(word)} and not from the registry", _host(word)
    )


# --- Names


@lru_cache(1)
def popular() -> dict[str, dict[str, int]]:
    """Names by ecosystem, with their rank. From the download counts of npm and PyPI."""
    text = gzip.decompress(files("gatehold.codeguard").joinpath("popular.txt.gz").read_bytes())
    found = {}
    for part in text.decode().strip().split("\n\n"):
        ecosystem, *names = part.split("\n")
        found[ecosystem] = {name: rank for rank, name in enumerate(names)}
    return found


def _bare(name: str) -> str:
    """Equal for names that are read alike."""
    plain = re.sub(r"[-_.]", "", name.replace("I", "l").lower())
    return plain.replace("0", "o").replace("1", "l").replace("rn", "m").replace("vv", "w")


@lru_cache(2)
def _bare_names(ecosystem: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for name in popular()[ecosystem]:
        found.setdefault(_bare(name), name)
    return found


_LETTERS = "abcdefghijklmnopqrstuvwxyz0123456789-."


def _one_away(name: str) -> Iterator[str]:
    for i in range(len(name) + 1):
        head, tail = name[:i], name[i:]
        if tail:
            yield head + tail[1:]
            if len(tail) > 1:
                yield head + tail[1] + tail[0] + tail[2:]
            yield from (head + letter + tail[1:] for letter in _LETTERS)
        yield from (head + letter + tail for letter in _LETTERS)


def resembles(one: Package) -> str | None:
    """The popular package that this one could be taken for."""
    ranks = popular()[one.ecosystem]
    if one.name in ranks or len(one.name) < 4:
        return None
    if same := _bare_names(one.ecosystem).get(_bare(one.name)):
        return same
    near = [other for other in _one_away(one.name) if other in ranks]
    if near:
        return min(near, key=ranks.__getitem__)
    parts = one.name.split("-")
    turned = "-".join(reversed(parts))
    return turned if len(parts) > 1 and turned in ranks else None


# --- Asking


class Registries:
    """Every answer is from the registry that the package would come from."""

    def __init__(
        self,
        *,
        npm: str = "https://registry.npmjs.org",
        downloads: str = "https://api.npmjs.org/downloads/point/last-week",
        pypi: str = "https://pypi.org/pypi",
        osv: str = "https://api.osv.dev/v1/querybatch",
        transport: httpx2.BaseTransport | None = None,
    ) -> None:
        self._npm, self._downloads, self._pypi, self._osv = npm, downloads, pypi, osv
        self._transport = transport

    def ask(self, wanted: Iterable[Package]) -> dict[Package, Checked]:
        """Those that could not be reached are not ``reached``. Takes a few seconds at most."""
        names = list(dict.fromkeys(wanted))[:MOST]
        if not names:
            return {}
        client = httpx2.Client(
            transport=self._transport,
            timeout=httpx2.Timeout(TIMEOUT_S, connect=2.0),
            follow_redirects=False,
            headers={"User-Agent": f"gatehold/{__version__.partition('+')[0]}"},
        )
        pool = ThreadPoolExecutor(min(16, len(names)))
        try:
            futures = {one: pool.submit(self._one, client, one) for one in names}
            done, _ = wait(futures.values(), timeout=LONGEST_S)
            return {
                one: task.result() if task in done else Checked() for one, task in futures.items()
            }
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
            client.close()

    def _get(self, client: httpx2.Client, url: str) -> tuple[int, Any]:
        with client.stream("GET", url) as answer:
            if answer.status_code != 200:
                return answer.status_code, None
            body = bytearray()
            for part in answer.iter_bytes():
                body += part
                if len(body) > MAX_ANSWER:
                    # Nothing small and new is described at such length.
                    return 200, None
            return 200, json.loads(bytes(body))

    def _one(self, client: httpx2.Client, one: Package) -> Checked:
        try:
            found, latest = (
                self._npm_one(client, one)
                if one.ecosystem == "npm"
                else self._pypi_one(client, one)
            )
            if not found.reached:
                return found
            advisory = found.advisory or self._advisory(client, one, latest, exists=found.exists)
            return Checked(**{**asdict(found), "advisory": advisory})
        except (httpx2.HTTPError, RuntimeError, ValueError, KeyError, TypeError, AttributeError):
            return Checked()

    def _npm_one(self, client: httpx2.Client, one: Package) -> tuple[Checked, str | None]:
        name = quote(one.name, safe="@")
        if one.name in popular()["npm"]:
            # All about it can be many megabytes, and its age is no question.
            status, data = self._get(client, f"{self._npm}/{name}/latest")
            return Checked(reached=status in (200, 404), exists=status != 404), (data or {}).get(
                "version"
            )
        status, data = self._get(client, f"{self._npm}/{name}")
        if status == 404:
            return Checked(reached=True, exists=False), None
        if status != 200:
            return Checked(), None
        if data is None:
            return Checked(reached=True), None
        latest = (data.get("dist-tags") or {}).get("latest")
        about = (data.get("versions") or {}).get(latest) or {}
        created = (data.get("time") or {}).get("created")
        if not data.get("versions"):
            return Checked(reached=True, exists=False), None
        scripts = about.get("scripts") or {}
        status, counted = self._get(client, f"{self._downloads}/{name}")
        return Checked(
            reached=True,
            created=datetime.fromisoformat(created) if created else None,
            downloads=counted.get("downloads") if status == 200 and counted else None,
            install_script=bool(
                about.get("hasInstallScript")
                or {"preinstall", "install", "postinstall"} & scripts.keys()
            ),
            # npm replaces what it removes for security reasons by an empty package.
            advisory="removed by npm" if str(latest).endswith("-security") else None,
        ), latest

    def _pypi_one(self, client: httpx2.Client, one: Package) -> tuple[Checked, str | None]:
        status, data = self._get(client, f"{self._pypi}/{quote(one.name)}/json")
        if status == 404:
            return Checked(reached=True, exists=False), None
        if status != 200:
            return Checked(), None
        if data is None:
            return Checked(reached=True), None
        times = [
            datetime.fromisoformat(file["upload_time_iso_8601"])
            for release in (data.get("releases") or {}).values()
            for file in release
        ]
        if not times:
            return Checked(reached=True, exists=False), None
        return Checked(reached=True, created=min(times)), (data.get("info") or {}).get("version")

    def _advisory(
        self, client: httpx2.Client, one: Package, latest: str | None, *, exists: bool
    ) -> str | None:
        """Only for the versions in question: some well-known packages had one bad version."""
        package = {"name": one.name, "ecosystem": one.ecosystem}
        versions = {version for version in (one.version, latest) if version}
        queries: list[dict[str, Any]] = [
            {"package": package, "version": v} for v in sorted(versions)
        ]
        if not exists or not queries:
            queries = [{"package": package}]
        answer = client.post(self._osv, json={"queries": queries})
        if answer.status_code != 200:
            return None
        for result in answer.json().get("results") or []:
            for vulnerability in result.get("vulns") or []:
                if str(vulnerability.get("id", "")).startswith("MAL-"):
                    return str(vulnerability["id"])[:60]
        return None


# --- Judging


def judge(one: Package, checked: Checked, line: int | None = None) -> Found | None:
    """The worst that there is to say about a package."""

    def found(rule: Rule, why: str) -> Found:
        return Found(rule, why, one.name, line)

    name = f"{one.name} ({one.ecosystem})"
    if checked.advisory:
        return found(MALICIOUS, f"{name} is known to be malicious: {checked.advisory}")
    like = resembles(one)
    if not checked.reached:
        if one.name in popular()[one.ecosystem]:
            return None
        if like:
            return found(LOOK_ALIKE, f"{name} is named almost like {like}")
        return found(UNCHECKED, f"{name} is not well known, and could not be looked up")
    if not checked.exists:
        hint = f". Maybe {like} is meant" if like else ""
        return found(MISSING, f"{name} does not exist{hint}")
    if one.name in popular()[one.ecosystem]:
        return None
    age = datetime.now(UTC) - checked.created if checked.created else None
    used = checked.downloads
    established = (
        age is None or (age > ESTABLISHED and used is None) or (used or 0) > MANY_DOWNLOADS
    )
    if like and not established:
        return found(LOOK_ALIKE, f"{name} is named almost like {like}, which is used far more")
    if checked.install_script and not established:
        return found(INSTALL_SCRIPT, f"{name} runs a script on this computer when it is installed")
    if age is not None and age < NEW:
        return found(YOUNG, f"{name} is {max(0, age.days)} days old")
    if used is not None and used < FEW_DOWNLOADS:
        return found(YOUNG, f"{name} was downloaded {used} times in the last week")
    return None


def is_private(name: str, patterns: Iterable[str]) -> bool:
    return any(fnmatchcase(name.lower(), pattern.lower()) for pattern in patterns)
