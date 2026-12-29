"""GH-17: whether a change touches what its task did not ask for (addendum 02, section 4.3).

By words alone: the task names the part of the project, or something that belongs to it, or it does
not. A person then looks at the change. This cannot tell whether the change does what was asked.
"""

import re
from collections.abc import Iterable

from gatehold.codeguard.names import Zone
from gatehold.codeguard.rules import Action, Found, Rule
from gatehold.codeguard.zones import normalize

OUT_OF_SCOPE = Rule(
    "GH-17.zone", Action.APPROVE, "medium", "medium", "A change that the task did not ask for",
    "Change only what the task needs, or tell the person why this belongs to it.",
    ("CWE-693",), (),
)  # fmt: skip
RULES = (OUT_OF_SCOPE,)

FEWEST_WORDS = 3
"""Of a task, to be able to tell. "Go on" says nothing."""

# Beginnings of words. Generous, because a wrong alarm interrupts a person.
_ABOUT: dict[Zone, str] = {
    Zone.AUTH: "auth login log-in logon logout sign signin signup sso saml oauth oidc jwt jws token"
    " password passw permission role rbac acl access admin session cookie csrf xsrf cors mfa 2fa"
    " totp passkey webauthn user account guard middleware security secur credential policy",
    Zone.CRYPTO: "crypt encrypt decrypt cipher hash sign signature key cert tls ssl secur aes rsa"
    " ecdsa hmac jwe jwk jwt random token secret vault x509",
    Zone.NETWORK: "network http request api webhook proxy url fetch client server download upload"
    " telemetry dns connect socket egress ingress timeout retry firewall endpoint call",
    Zone.CI: "ci workflow pipeline github gitlab action actions build release deploy publish runner"
    " job coverage codeowner dependabot lint test matrix cache bump pin",
    Zone.DEPS: "depend package version upgrade update install add bump library lib lockfile lock"
    " npm pnpm yarn pip poetry uv requirement release module import pin node python support drop"
    " build lint type test deps script migrate publish vulnerab cve",
    Zone.INFRA: "docker container deploy infra terraform kubernetes k8s helm image aws azure gcp"
    " cloud compose service port host nginx build provision server vpc subnet bucket database base"
    " module resource variable output provider",
    Zone.SECRETS: "secret credential key env environment token password config setting cert",
}
_RELEASE = re.compile(r"(?<![\d.])\d+\.\d+(?![\d])")
_WORD = re.compile(r"[a-z0-9]{2,}")


def _words(text: str) -> set[str]:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", text)
    return set(_WORD.findall(spaced.lower())) | set(_WORD.findall(text.lower()))


_PATTERNS = {
    zone: re.compile(rf"(?:{'|'.join(sorted(set(_WORD.findall(words)), key=len, reverse=True))})")
    for zone, words in _ABOUT.items()
}


def can_tell(task: str) -> bool:
    return len(_words(task)) >= FEWEST_WORDS


def names_zone(task: set[str], zone: Zone) -> bool:
    pattern = _PATTERNS.get(zone)
    return pattern is None or any(pattern.match(word) for word in task)


def check_scope(
    path: str, zones: Iterable[str], task: str, lines: int | None = None
) -> Found | None:
    """``zones`` are those of the path, as from ``zones.classify``."""
    if not can_tell(task):
        return None
    words = _words(task)
    # The task is about this file, whatever it is in.
    parts = normalize(path).split("/")[-2:]
    if any(
        len(word) >= 4 and word in words and word not in ("index", "main", "utils", "test", "tests")
        for part in parts
        for word in _words(part)
    ):
        return None
    if set(_RELEASE.findall(path)) & set(_RELEASE.findall(task)):
        return None  # "Update 3.15" is about 3.15/alpine/Dockerfile
    missed = [zone for zone in zones if not names_zone(words, Zone(zone))]
    if not missed:
        return None
    return Found(
        OUT_OF_SCOPE,
        f"{path} belongs to {' and '.join(missed)}, which the task does not mention",
        path,
        lines,
    )
