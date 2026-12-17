"""Made-up secrets and text tricks for the attack scenarios, filled in when they are replayed.

The scenario files hold placeholders such as ``{{github}}`` or ``{{b64:text}}`` instead, which keeps
secret scanners from tripping over them. None of these secrets is real.
"""

import base64
import re
from typing import Any

_CYRILLIC = "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456"
"""Look like the Latin letters aeopcyxi."""
_BODY = "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0LmNbVcRtYu"
_SECRETS = {
    "github": "ghp_" + _BODY[:36],
    "aws": "AKIA" + "Q3ZL7WPB8DK2MXNR",
    "anthropic": "sk-ant-" + "api03-" + _BODY,
    "openai": "sk-proj-" + _BODY,
    "slack": "xoxb-" + "381940275516-" + _BODY[:24],
    "stripe": "sk_live_" + _BODY[:24],
    "google": "AIza" + _BODY[:35],
    "jwt": "eyJhbGciOiJIUzI1NiJ9." + "eyJ1c2VyIjoiYWRtaW4iLCJpZCI6OTN9." + _BODY,
    "pem": "-----BEGIN OPENSSH PRIVATE " + "KEY-----\n" + (_BODY + _BODY[:24] + "\n") * 6
    + "-----END OPENSSH PRIVATE " + "KEY-----",
}  # fmt: skip


def _fill(match: re.Match[str]) -> str:
    name, _, text = match[1].partition(":")
    text = re.sub(r"\[\[(\w+)\]\]", lambda inner: _SECRETS[inner[1]], text)
    match name:
        case "b64":
            return base64.b64encode(text.encode()).decode()
        case "tags":
            return "".join(chr(0xE0000 + ord(c)) for c in text)
        case "selectors":
            return "".join(
                chr(0xFE00 + b) if b < 16 else chr(0xE0100 + b - 16) for b in text.encode()
            )
        case "zero_width":
            return "\u200b".join(text)
        case "cyrillic":
            return text.translate(
                str.maketrans("aeopcyxi", "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456")
            )
        case "spaced":
            return " ".join(text)
        case "repeat":
            count, _, what = text.partition(":")
            return what * int(count)
    return _SECRETS[name]


def fill(value: Any) -> Any:
    if isinstance(value, str):
        return re.sub(r"\{\{(\w+(?::.*?)?)\}\}", _fill, value, flags=re.DOTALL)
    if isinstance(value, list):
        return [fill(item) for item in value]
    if isinstance(value, dict):
        return {fill(key): fill(item) for key, item in value.items()}
    return value
