"""Names used by Code Guard. Kept free of other imports, as in ``gatehold.control``."""

from enum import StrEnum


class CapturePoint(StrEnum):
    """Where a change was seen (addendum 02, section 2)."""

    AGENT_HOOK = "C1"
    GIT_HOOK = "C2"
    MCP = "C3"
    PULL_REQUEST = "C4"


class CodeMode(StrEnum):
    """How much is blocked in a repository (addendum 02, section 5)."""

    STRICT = "strict"
    BALANCED = "balanced"
    MONITOR = "monitor"


class CodeDecision(StrEnum):
    ALLOWED = "allowed"
    BLOCKED = "blocked"
    WAITING = "waiting"
    """Until a person approves it."""
    APPROVED = "approved"
    OVERRIDDEN = "overridden"


class OverrideScope(StrEnum):
    ONCE = "once"
    SESSION = "session"
    """This file, for the rest of the coding session."""
    ALWAYS = "always"
    """An entry in the repository's list of exceptions."""


class Zone(StrEnum):
    """Parts of a repository where a change can weaken security."""

    AUTH = "auth"
    CRYPTO = "crypto"
    NETWORK = "network"
    CI = "ci"
    DEPS = "deps"
    INFRA = "infra"
    AGENT_CONFIG = "agent-config"
    SECRETS = "secrets"


class FindingSource(StrEnum):
    RULES = "rules"
    SEMGREP = "engine:semgrep"
    OSV = "engine:osv"
    GITLEAKS = "engine:gitleaks"
    AI_REVIEWER = "ai_reviewer"


class FindingStatus(StrEnum):
    OPEN = "open"
    FALSE_POSITIVE = "false_positive"
    RESOLVED = "resolved"
