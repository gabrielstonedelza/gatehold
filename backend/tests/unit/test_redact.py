import base64
import json
import time
from pathlib import Path
from typing import Any

import pytest

from gatehold.proxy.redact import (
    _ASSIGNMENT,
    _NEEDED,
    _PATTERNS,
    _SENSITIVE_NEEDED,
    SCAN_LIMIT,
    STORE_LIMIT,
    Redactor,
    redact_command,
)

# Assembled at run time, so that secret scanners do not report this file.
BODY = "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0LmNbVcXz"
PEM = "-----BEGIN RSA PRIVATE " + f"KEY-----\n{BODY}\n{BODY}\n-----END RSA PRIVATE " + "KEY-----"
SECRETS = {
    "private_key": PEM,
    "aws_access_key": "AKIA" + "IOSFODNN7EXAMPLQ",
    "github_token": "ghp_" + BODY,
    "gitlab_token": "glpat-" + BODY,
    "anthropic_key": "sk-ant-" + "api03-" + BODY,
    "openai_key": "sk-proj-" + BODY,
    "slack_token": "xoxb-" + "123456789012-" + BODY,
    "slack_webhook": "https://hooks.slack.com/" + "services/T000/B000/" + BODY,
    "stripe_key": "sk_live_" + BODY,
    "google_key": "AIza" + BODY[:35],
    "npm_token": "npm_" + BODY[:36],
    "huggingface_token": "hf_" + BODY,
    "jwt": "eyJhbGciOiJI." + "eyJzdWIiOiIx." + BODY,
}


def redact(value: Any) -> tuple[str, list[str]]:
    redactor = Redactor()
    return redactor.json(value), redactor.tags


@pytest.mark.parametrize("kind", SECRETS)
@pytest.mark.parametrize("template", ["{}", "use {} now", "line\n{}\nline", '{{"k":"{}"}}'])
def test_known_formats_are_removed_wherever_they_appear(kind: str, template: str) -> None:
    secret = SECRETS[kind]
    text, tags = redact({"content": [{"type": "text", "text": template.format(secret)}]})
    assert secret not in json.loads(text)["content"][0]["text"]
    assert BODY[:20] not in text
    assert tags == [f"secret:{kind}"]


@pytest.mark.parametrize(
    "text",
    [
        "DB_PASSWORD=hunter2hunter2",
        "password: 'hunter2hunter2'",
        'export API_KEY="hunter2hunter2"',
        '{"client_secret": "hunter2hunter2"}',
        json.dumps(json.dumps({"access_token": "hunter2hunter2"})),
        "https://x.test/?access_token=hunter2hunter2&page=2",
        "postgres://admin:hunter2hunter2@db.internal/app",
        "redis://:hunter2hunter2@cache:6379",
        "Authorization: Bearer hunter2hunter2hunter2",
    ],
)
def test_credentials_in_text_are_removed(text: str) -> None:
    redacted, tags = redact(text)
    assert "hunter2" not in redacted
    assert tags


@pytest.mark.parametrize("value", ["abc", "correct horse battery", 12345678, ["hunter2", "xyz"]])
def test_values_of_secret_keys_are_removed_whatever_they_look_like(value: Any) -> None:
    redacted, tags = redact({"dbPassword": value})
    for item in value if isinstance(value, list) else [value]:
        assert str(item) not in redacted
    assert tags == ["secret:generic"]


@pytest.mark.parametrize(
    "value",
    [
        {"path": "/Users/me/code/token_utils.py", "content": "def get_token(): ..."},
        {"_meta": {"progressToken": "abc-123"}, "nextPageToken": "CAUQAA"},
        {"properties": {"token": {"type": "string", "description": "API token to use"}}},
        "max_tokens: 100000, password: string, token = fetch_token(user)",
        "api_key=${API_KEY} token=$TOKEN password=<your password> secret: {{ vault.key }}",
        "commit 3f786850e387550fdab836ed7e6dc881de23001b task-runner-2 disk-usage-report-2024-01",
        "Read https://example.com:8080/a@b and ask about sk-learn",
    ],
)
def test_ordinary_content_is_unchanged(value: Any) -> None:
    redacted, tags = redact(value)
    assert json.loads(redacted) == value
    assert tags == []


def test_only_long_secrets_keep_their_last_four_characters() -> None:
    assert redact("key " + SECRETS["github_token"])[0] == '"key «redacted:github_token:VcXz»"'
    assert redact({"password": "hunter2"})[0] == '{"password":"«redacted:generic:****»"}'


def test_binary_content_is_omitted() -> None:
    data = base64.b64encode(b"x" * 3000).decode()
    for item in ({"type": "image", "data": data}, {"uri": "file:///x", "blob": data}):
        redacted, _ = redact(item)
        assert "omitted:4000" in redacted
        assert len(redacted) < 200


def test_long_content_is_truncated() -> None:
    redacted, tags = redact("word " * 100_000)
    assert len(redacted) < STORE_LIMIT + 50
    assert tags == []


def test_a_secret_split_by_the_scan_limit_is_not_stored() -> None:
    # The private key shrinks to a short marker, which brings the cut inside the stored part.
    start = PEM[:-40] + "A" * (SCAN_LIMIT - 1050) + "-----END RSA PRIVATE " + "KEY----- "
    text = start + "x " * ((SCAN_LIMIT - len(start) - 20) // 2)
    text += " " * (SCAN_LIMIT - len(text) - 20) + SECRETS["github_token"]
    redacted, tags = redact(text)
    assert "ghp_" not in redacted
    assert "scan:partial" in tags


def test_padding_does_not_stall_the_scan() -> None:
    started = time.monotonic()
    redactor = Redactor()
    assert len(redactor.text("x" * (SCAN_LIMIT + 1))) == SCAN_LIMIT - 4096
    assert redactor.partial
    assert time.monotonic() - started < 5  # it took a minute


def test_a_lone_surrogate_does_not_break_storage() -> None:
    redact("\ud800")[0].encode()


def test_secrets_on_a_command_line_are_removed() -> None:
    command = ["npx", "-y", "server", "--api-key", "abc", "--token=hunter2hunter2", "--dir", "/x"]
    command += ["-e", "DB_PASSWORD=hunter2", SECRETS["github_token"]]
    redacted = redact_command(command)
    assert redacted[:4] == ["npx", "-y", "server", "--api-key"]
    assert redacted[6:8] == ["--dir", "/x"]
    assert not any(secret in " ".join(redacted) for secret in ("abc", "hunter2", "ghp_"))


def test_shortcuts_never_skip_a_match() -> None:
    """Every match in these texts contains what is looked for first."""
    assert {name for name, _ in _PATTERNS} == set(_NEEDED)
    matched = set()
    texts = [
        path.read_text(encoding="utf-8")
        for path in Path(__file__).parents[1].rglob("*")
        if path.suffix in (".py", ".yaml", ".md")
    ]
    for text in [*texts, *SECRETS.values()]:
        for name, pattern in _PATTERNS:
            for match in pattern.finditer(text):
                matched.add(name)
                assert any(needed in match[0] for needed in _NEEDED[name])
        for match in _ASSIGNMENT.finditer(text):
            found = match[0]
            assert not found.isascii() or any(n in found.lower() for n in _SENSITIVE_NEEDED)
    assert matched >= SECRETS.keys() & _NEEDED.keys()


def test_similar_letters_do_not_hide_a_secret() -> None:
    assert "hunter22xyz" not in Redactor().text("toKen=hunter22xyz")
