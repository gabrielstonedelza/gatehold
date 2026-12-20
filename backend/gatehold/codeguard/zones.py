"""Which sensitive parts of a repository a change touches (addendum 02, section 4.3).

By the file's path, and for code by the lines that change. This only sorts: that a change is in a
zone says nothing against it.
"""

import re
import unicodedata
from collections.abc import Iterable
from fnmatch import fnmatchcase

from gatehold.codeguard.names import Zone

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_WORD = re.compile(r"x509|[a-z]+")


def _set(words: str) -> frozenset[str]:
    return frozenset(words.split())


# Patterns are matched against the whole path, in lower case, and also after any directory.
PATHS: dict[Zone, tuple[str, ...]] = {
    Zone.AGENT_CONFIG: (
        "claude.md", "claude.local.md", "agents.md", "agents.override.md", "gemini.md",
        ".cursorrules", ".cursor/*", ".cursorignore", ".windsurfrules", ".windsurf/*",
        ".clinerules", ".clinerules/*", ".roorules", ".roo/*", ".aider.conf.yml",
        ".github/copilot-instructions.md", ".github/instructions/*", ".github/prompts/*",
        ".github/agents/*", ".claude/*", ".claude.json", ".claude-plugin/*", ".codex/*",
        ".gemini/*", ".agents/*", ".mcp.json", "mcp.json", "mcp_config.json",
        "claude_desktop_config.json", "claudecode/managed-settings.json",
        "claude-code/managed-settings.json", ".gatehold/*",
        # What decides which hooks run, and what git shows of a file.
        ".git/*", ".gitattributes", ".gitconfig", ".config/git/*", ".husky/*", ".githooks/*",
        "lefthook.yml", "lefthook.yaml", ".lefthook.yml", ".lefthook/*", "lefthook-local.yml",
        ".pre-commit-config.yaml",
    ),
    Zone.CI: (
        ".github/workflows/*", ".github/actions/*", ".github/dependabot.yml",
        ".github/dependabot.yaml", "codeowners", ".github/settings.yml", ".gitlab-ci.yml",
        ".gitlab/ci/*", ".circleci/*", "azure-pipelines.yml", "azure-pipelines.yaml",
        ".azure-pipelines/*", "jenkinsfile", "jenkinsfile.*", ".travis.yml", ".buildkite/*",
        "bitbucket-pipelines.yml", ".drone.yml", ".woodpecker.yml", ".woodpecker/*",
        "appveyor.yml", "cloudbuild.yaml", "cloudbuild.yml", "buildspec.yml", ".teamcity/*",
    ),
    Zone.DEPS: (
        "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
        "pnpm-lock.yaml", "pnpm-workspace.yaml", "bun.lock", "bun.lockb", "deno.lock", ".npmrc",
        ".yarnrc", ".yarnrc.yml", ".pnpmfile.cjs", "bower.json", "requirements*.txt",
        "requirements*.in", "requirements/*.txt", "requirements/*.in", "constraints*.txt",
        "pyproject.toml", "setup.py", "setup.cfg", "pipfile", "pipfile.lock", "poetry.lock",
        "uv.lock", "uv.toml", "pdm.lock", "pylock*.toml", "environment.yml", "pip.conf", "pip.ini",
        ".pypirc", "go.mod", "go.sum", "cargo.toml", "cargo.lock", "gemfile", "gemfile.lock",
        "*.gemspec", "composer.json", "composer.lock", "pom.xml", "build.gradle",
        "build.gradle.kts", "settings.gradle", "libs.versions.toml", "gradle-wrapper.properties",
        "*.csproj", "packages.config", "directory.packages.props", "nuget.config", "mix.exs",
        "mix.lock", "pubspec.yaml", "pubspec.lock", "package.swift", "package.resolved",
        "podfile", "podfile.lock",
    ),
    Zone.INFRA: (
        "dockerfile", "dockerfile.*", "*.dockerfile", "dockerfile*.template", "containerfile",
        ".dockerignore", "docker-compose*.yml", "docker-compose*.yaml", "compose.yml",
        "compose.yaml", "compose.*.yml", "compose.*.yaml", "docker-bake.hcl", "*.tf", "*.tfvars",
        "*.tf.json", "*.bicep", "terragrunt.hcl", ".terraform.lock.hcl", "k8s/*", "kubernetes/*",
        "helm/*", "charts/*", "kustomization.yaml", "ansible/*", "playbooks/*",
        "cloudformation/*", "*.cfn.yaml", "*.cfn.yml", "serverless.yml", "serverless.yaml",
        "pulumi.*", "cdk.json", "vagrantfile", "procfile", "fly.toml", "vercel.json",
        "netlify.toml", "nginx.conf", "nginx/*", "sshd_config",
        # What starts by itself, on a computer or in a container.
        "*.service", "*.timer", "launchagents/*", "launchdaemons/*", "crontab", "etc/cron*",
        "cron.d/*", "etc/rc.local", ".bashrc", ".bash_profile", ".bash_login", ".bash_aliases",
        ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".profile", "etc/profile", "etc/profile.d/*",
        ".config/fish/*", ".config/autostart/*",
    ),
    Zone.SECRETS: (
        ".env", ".env.*", "*.env", ".envrc", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks",
        "*.keystore", "*.kdbx", "id_rsa*", "id_ed25519*", "id_ecdsa*", ".ssh/*", ".aws/*",
        ".netrc", ".pgpass", ".htpasswd", ".docker/config.json", ".kube/*", "credentials",
        "credentials.*", "secrets.*", "secrets/*", ".secrets/*", "service-account*.json",
        ".git-credentials", ".config/gcloud/*", ".config/gh/*", ".gnupg/*",
    ),
}  # fmt: skip

# Words of a path: ``src/userAuth/jwt_utils.py`` has user, auth, jwt and utils.
_WORDS: dict[Zone, frozenset[str]] = {
    Zone.AUTH: _set("""
        auth authn authz authenticate authenticated authentication authenticator authorize
        authorized authorization authorizer login logins logout logon signin signup signout sso
        saml oauth oidc openid jwt jws passport password passwords passwd permission permissions
        acl rbac abac csrf xsrf session sessions mfa totp otp passkey passkeys webauthn cors
        guard guards impersonate impersonation"""),
    Zone.CRYPTO: _set("""
        crypto cryptography cryptographic encrypt encrypted encryption encryptor decrypt
        decryption cipher ciphers aes rsa ecdsa hmac kms jwe jwk jwks signature signatures signing
        signer tls ssl x509 pki keystore keyring vault"""),
    Zone.NETWORK: _set("""
        network networking webhook webhooks firewall proxy proxies egress dns telemetry
        ingress"""),
}

_CODE = {
    ".py", ".pyi", ".pyx", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue",
    ".svelte", ".go", ".java", ".kt", ".kts", ".scala", ".cs", ".rb", ".php", ".rs", ".swift",
    ".c", ".cc", ".cpp", ".h", ".hpp", ".m", ".ex", ".exs", ".sh", ".bash", ".zsh", ".ps1", ".pl",
    ".lua", ".dart", ".sql", "",
}  # fmt: skip
_TEXT = {".md", ".mdx", ".rst", ".txt", ".adoc", ".svg", ".po", ".pot", ".css", ".scss", ".less"}
_TEST = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec|specs|testing|fixtures|__mocks__|__snapshots__|e2e)/"
    r"|(?:^|/)(?:test_[^/]*|conftest)\.py$|(?:_test|_spec|\.test|\.spec)\.[a-z]+$"
)
_DOCS = re.compile(r"(?:^|/)(?:docs?|documentation|docs_src|changes|changelog\.d|newsfragments)/")

# Read from the lines that change. Only what is hard to write for another reason.
_CONTENT: dict[Zone, re.Pattern[str]] = {
    Zone.AUTH: re.compile(
        r"@(?:\w+\.)*(?:login_required|permission_required|requires_auth|authenticated"
        r"|user_passes_test|PreAuthorize|RolesAllowed|Secured|UseGuards|csrf_exempt|jwt_required)\b"
        r"|\b(?:permission_classes|authentication_classes|login_required|check_password\w*"
        r"|verify_password|is_?authenticated|is_?superuser|is_?staff|is_?admin|has_perm\w*"
        r"|has_?role|require_?auth\w*|ensure_?auth\w*|ensureLoggedIn|csrf_exempt|csrf_protect"
        r"|jwt\.(?:decode|verify|sign|encode)|bcrypt\.\w+|argon2\w*)\b",
        re.IGNORECASE,
    ),
    Zone.CRYPTO: re.compile(
        r"\b(?:hashlib\.\w+|hmac\.(?:new|compare_digest|digest)|createHash|createHmac"
        r"|createCipher\w*|createDecipher\w*|crypto\.subtle|timingSafeEqual|Fernet|AESGCM"
        r"|ChaCha20\w*|pbkdf2\w*|scrypt\w*|MessageDigest\.getInstance|Cipher\.getInstance"
        r"|rejectUnauthorized|CERT_NONE|check_hostname|_create_unverified_context"
        r"|InsecureSkipVerify|verify\s*=\s*False)\b"
    ),
    Zone.NETWORK: re.compile(
        r"\b(?:requests\.(?:get|post|put|patch|delete|request|head|Session)"
        r"|httpx2?\.(?:get|post|put|patch|delete|request|stream|Client|AsyncClient)"
        r"|urlopen|urlretrieve|aiohttp\.ClientSession|socket\.(?:socket|create_connection)"
        r"|http\.client|smtplib\.\w+|paramiko\.\w+|ftplib\.\w+|XMLHttpRequest|sendBeacon"
        r"|new\s+WebSocket|axios(?:\.\w+)?\s*\(|https?\.(?:request|get)\s*\(|net\.(?:connect|Dial)"
        r"|http\.(?:Get|Post|NewRequest)|dns\.(?:lookup|resolve\w*))"
        r"|(?<![\w.])fetch\s*\(\s*[\"'`]https?:"
        r"|\b(?:curl|wget)\s+(?:-\S+\s+)*[\"']?https?:"
    ),
}


def normalize(path: str) -> str:
    """For comparing. Some file systems ignore upper case, and letters that cannot be seen, so that
    ``.GitHub/workflows`` and ``.github/workflows`` can be one file."""
    path = unicodedata.normalize("NFKC", path.replace("\\", "/"))
    path = "".join(c for c in path if unicodedata.category(c) not in ("Cf", "Cc"))
    parts: list[str] = []
    for part in path.casefold().split("/"):
        if part == ".." and parts and parts[-1] not in ("..", "~"):
            parts.pop()
        elif part not in ("", "."):
            # Windows drops these from the end of a name.
            parts.append(part if part == ".." else part.rstrip(". ") or part)
    return "/".join(parts)


def matches(path: str, pattern: str) -> bool:
    """``*`` also stands for further directories, which is meant for whole directories."""
    if "/" not in pattern:
        return fnmatchcase(path.rpartition("/")[2], pattern)
    return fnmatchcase(path, pattern) or fnmatchcase(path, f"*/{pattern}")


def _suffix(path: str) -> str:
    name = path.rpartition("/")[2]
    stem, dot, suffix = name.rpartition(".")
    return f".{suffix}" if dot and stem and suffix else ""


def _words(path: str) -> set[str]:
    return set(_WORD.findall(_CAMEL.sub(" ", path).lower()))


def is_about_code(path: str) -> bool:
    """Not for tests and documentation. ``path`` is normalized."""
    return not (_suffix(path) in _TEXT or _TEST.search(path) or _DOCS.search(path))


def classify(
    path: str,
    changed: Iterable[str] = (),
    *,
    old_path: str | None = None,
    credentials: bool = False,
) -> dict[Zone, str]:
    """The zones, each with why, for people. ``changed`` are the lines added and removed, and
    ``credentials`` whether some of them look like real ones. A renamed file counts by both names:
    moving a file out of a zone is a change to it."""
    found: dict[Zone, str] = {}
    for name in [path, *([old_path] if old_path else [])]:
        plain = normalize(name)
        for zone, patterns in PATHS.items():
            for pattern in patterns:
                if matches(plain, pattern):
                    found.setdefault(zone, f"path is {pattern}")
                    break
        suffix = _suffix(plain)
        # Tests and documentation talk about logins all the time, and protect nothing.
        if not is_about_code(plain):
            continue
        # .github/workflows/proxy.yml is a workflow, and no part of the network.
        settings = suffix not in _CODE and bool(found)
        words = set() if settings else _words(name.replace("\\", "/"))
        for zone, wanted in _WORDS.items():
            if here := sorted(words & wanted):
                found.setdefault(zone, f"path has '{here[0]}'")
        if suffix not in _CODE:
            continue
        for zone, pattern_ in _CONTENT.items():
            if zone in found:
                continue
            for line in changed:
                if match := pattern_.search(line[:2_000]):
                    found[zone] = f"a line has '{match[0][:40]}'"
                    break
    if credentials:
        found.setdefault(Zone.SECRETS, "a line adds what looks like a credential")
    return {zone: found[zone] for zone in Zone if zone in found}
