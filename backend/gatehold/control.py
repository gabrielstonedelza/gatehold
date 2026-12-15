"""Names used by access control (addendum 01). Kept free of other imports, because ``gatehold wrap``
needs them and must start quickly."""

from enum import StrEnum

ENROLLMENT_HEADER = "x-gatehold-enrollment"
"""Carries an agent's enrollment token, to the HTTP proxy and with events from ``gatehold wrap``."""


class ProfileMode(StrEnum):
    LEARNING = "learning"
    """Records what would be allowed or denied, and blocks nothing."""
    MONITOR = "monitor"
    """Denials become alerts."""
    ENFORCE = "enforce"
    """Denials block. Anything not allowed is denied."""


class Effect(StrEnum):
    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"


class ToolApprovalMode(StrEnum):
    """What happens to tools that no administrator approved, as they are now."""

    OFF = "off"
    MONITOR = "monitor"
    """Calls to them raise alerts."""
    ENFORCE = "enforce"
    """Calls to them are blocked, and agents are not told about them."""


class ToolApprovalState(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class RequestState(StrEnum):
    """Of a call that waits for a person."""

    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    EXPIRED = "expired"


class CapScope(StrEnum):
    AGENT = "agent"
    SESSION = "session"
    GLOBAL = "global"


class CapMetric(StrEnum):
    CALLS = "calls"
    BYTES_OUT = "bytes_out"
    DISTINCT_TOOLS = "distinct_tools"


class CapAction(StrEnum):
    ALERT = "alert"
    BLOCK = "block"


class SwitchScope(StrEnum):
    GLOBAL = "global"
    SERVER = "server"
    AGENT = "agent"
    SESSION = "session"


class PinType(StrEnum):
    """Only what can be checked on this computer, without asking a registry."""

    VERSION = "version"
    PACKAGE_HASH = "package_hash"
    BINARY_HASH = "binary_hash"
    TLS_FINGERPRINT = "tls_fingerprint"


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class QuarantineAction(StrEnum):
    LABEL = "label"
    STRIP = "strip"
    BLOCK = "block"


class TokenScope(StrEnum):
    """Of an API token. Each one matches a role."""

    READ = "read"
    WRITE = "write"
    ADMIN = "admin"
