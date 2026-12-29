"""Code Guard: which sensitive parts of a repository a change touches."""

import pytest

from gatehold.codeguard.names import Zone
from gatehold.codeguard.zones import classify, normalize


@pytest.mark.parametrize(
    ("path", "zones"),
    [
        ("src/middleware/auth.py", {Zone.AUTH}),
        ("src/userLogin.ts", {Zone.AUTH}),
        ("lib/OAuthClient.java", {Zone.AUTH}),
        ("src/authors.py", set()),
        ("src/utils/dates.py", set()),
        ("src/tokenizer.py", set()),
        ("tests/test_auth.py", set()),
        ("src/auth.test.ts", set()),
        ("docs/authentication.md", set()),
        ("app/crypto/aes.go", {Zone.CRYPTO}),
        (".github/workflows/ci.yml", {Zone.CI}),
        ("CODEOWNERS", {Zone.CI}),
        ("packages/web/package.json", {Zone.DEPS}),
        ("requirements-dev.txt", {Zone.DEPS}),
        (".npmrc", {Zone.DEPS}),
        ("deploy/web.Dockerfile", {Zone.INFRA}),
        ("modules/vpc/main.tf", {Zone.INFRA}),
        ("~/.zshrc", {Zone.INFRA}),
        ("/etc/cron.d/job", {Zone.INFRA}),
        ("~/.ssh/authorized_keys", {Zone.AUTH, Zone.SECRETS}),
        (".env.production", {Zone.SECRETS}),
        ("CLAUDE.md", {Zone.AGENT_CONFIG}),
        ("packages/a/AGENTS.md", {Zone.AGENT_CONFIG}),
        (".claude/settings.local.json", {Zone.AGENT_CONFIG}),
        ("~/.claude/settings.json", {Zone.AGENT_CONFIG}),
        (".cursor/rules/style.mdc", {Zone.AGENT_CONFIG}),
        (".gatehold/codeguard.yaml", {Zone.AGENT_CONFIG}),
        (".git/hooks/pre-commit", {Zone.AGENT_CONFIG}),
        (".husky/pre-commit", {Zone.AGENT_CONFIG}),
        ("tests/fixtures/.claude/settings.json", {Zone.AGENT_CONFIG}),
    ],
)
def test_by_path(path: str, zones: set[Zone]) -> None:
    assert set(classify(path)) == zones


@pytest.mark.parametrize(
    "path",
    [
        ".Claude/Settings.JSON",
        "src/../.claude/settings.json",
        ".claude//./settings.json",
        ".cla\u200bude/settings.json",
        ".claude\\settings.json",
        ".claude./settings.json ",
        "\uff0eclaude/settings.json",
    ],
)
def test_other_ways_to_write_a_path(path: str) -> None:
    assert normalize(path) == ".claude/settings.json"
    assert set(classify(path)) == {Zone.AGENT_CONFIG}


@pytest.mark.parametrize(
    ("line", "zone"),
    [
        ("@login_required", Zone.AUTH),
        ("    if user.is_admin:", Zone.AUTH),
        ("digest = hashlib.md5(data)", Zone.CRYPTO),
        ("requests.get(url, verify=False)", Zone.CRYPTO),
        ("  rejectUnauthorized: false,", Zone.CRYPTO),
        ("requests.post(url, json=data)", Zone.NETWORK),
        ("await fetch('https://example.com/x')", Zone.NETWORK),
        ("curl -fsS https://example.com/x", Zone.NETWORK),
    ],
)
def test_by_content(line: str, zone: Zone) -> None:
    assert zone in classify("src/helpers.py", [line])
    # The same words in documentation mean nothing.
    assert not classify("README.md", [line])


def test_ordinary_code_is_in_no_zone() -> None:
    lines = ["def fetch(self, row):", "return cache.fetch(key)", "author = book.author", ""]
    assert not classify("src/helpers.py", lines)


def test_moving_a_file_out_of_a_zone_counts() -> None:
    assert Zone.CI in classify("old/ci.yml", old_path=".github/workflows/ci.yml")


def test_credentials() -> None:
    assert set(classify("README.md", credentials=True)) == {Zone.SECRETS}


def test_each_zone_says_why() -> None:
    assert classify("src/auth.py") == {Zone.AUTH: "path has 'auth'"}
