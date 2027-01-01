"""The recorded form of an MCP message. Kept free of storage imports, so that ``gatehold wrap``
starts quickly."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field


def new_id() -> str:
    return uuid4().hex


def answer_id(event_id: str) -> str:
    """The id of the event with the answer to a request. It is how the two are found together."""
    return f"{event_id}.r"


class Direction(StrEnum):
    """Whether the message asks something (requests and notifications) or answers a request.
    Either side can ask: a server may, for example, send ``sampling/createMessage``."""

    REQUEST = "request"
    RESPONSE = "response"


class Decision(StrEnum):
    ALLOW = "allow"
    ALERT = "alert"
    BLOCK = "block"


class Transport(StrEnum):
    STDIO = "stdio"
    HTTP = "http"


class ClientType(StrEnum):
    CLAUDE_CODE = "claude-code"
    CURSOR = "cursor"
    CUSTOM = "custom"
    UNKNOWN = "unknown"


class ServerStatus(StrEnum):
    APPROVED = "approved"
    UNAPPROVED = "unapproved"
    BLOCKED = "blocked"


class PolicyMode(StrEnum):
    MONITOR = "monitor"
    ENFORCE = "enforce"


def client_type(name: str) -> ClientType:
    name = name.lower()
    if name.startswith("claude-code"):
        return ClientType.CLAUDE_CODE
    if name.startswith("cursor"):
        return ClientType.CURSOR
    return ClientType.UNKNOWN if name == "unknown" else ClientType.CUSTOM


class Earlier(BaseModel):
    """An answer that the agent got before, which is why a later call waits."""

    model_config = ConfigDict(frozen=True)

    ts: float
    server: str
    tool: str
    tags: list[str] = []
    event_id: str | None = None


@dataclass(frozen=True)
class ApprovalNeed:
    """Why a call waits for a person, and for how long at most."""

    reason: str
    timeout_s: int | None = None
    """Nothing for the default."""
    rule_id: str | None = None
    policy: str | None = None
    bound: str | None = None
    """If set, an approval only covers calls with the same value: the same call, after the same
    reads. It can only be approved once."""
    sends_to: tuple[str, ...] = ()
    """The recipients, for the person who decides."""
    earlier: tuple[Earlier, ...] = ()


@dataclass(frozen=True)
class Ruling:
    """What the policies say about a call."""

    decision: Decision
    policy: str | None = None
    message: str = ""
    """For the agent, if the call is blocked."""
    ref: str | None = None
    """The id of the event that records the call, which the agent is told if it is blocked."""
    profile_decision: str | None = None
    """What the agent's profile says, whether or not that was enforced."""
    matched_rule_id: str | None = None
    grant_id: str | None = None
    """The temporary grant that allowed the call, which the profile alone would not."""
    tags: tuple[str, ...] = ()
    """What the steps before the policies noticed, such as a tool that waits for approval."""
    approval: ApprovalNeed | None = None
    """Set if the call may only go on once a person allows it."""
    approval_request_id: str | None = None
    cap_triggered: str | None = None
    """The usage cap that the call went over."""


class Event(BaseModel):
    """One MCP message. Callers must redact secrets before building an Event (spec section 11)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(default_factory=new_id)
    ts: AwareDatetime
    session_id: str
    # Becomes a directory name, so it must not be able to leave the events directory.
    agent_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    server_id: str
    tool_name: str | None = None
    direction: Direction
    method: str
    # JSON text, cut off if long, so not always parseable.
    args_redacted: str | None = None
    result_redacted: str | None = None
    # Sizes as seen by the agent: ``bytes_in`` is what it received, ``bytes_out`` what it sent.
    bytes_in: int = 0
    bytes_out: int = 0
    latency_ms: float | None = None
    policy_decision: Decision = Decision.ALLOW
    sensitivity_tags: list[str] = []
    # What each step of the decision found (addendum 01, section 3.0). Missing in older events.
    profile_decision: str | None = None
    matched_rule_id: str | None = None
    grant_id: str | None = None
    approval_request_id: str | None = None
    quarantine_action: str | None = None
    quarantine_hash: str | None = None
    """SHA-256 of the result as the server sent it, if Gatehold changed it."""
    cap_triggered: str | None = None


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Signal(BaseModel):
    """Something suspicious about one message by itself. Found in the proxy, because only there is
    the whole message available."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str
    class_code: str
    rule: str
    severity: Severity
    confidence: Confidence
    title: str
    explanation: str
    excerpt: str
    """The redacted text that gave rise to this."""


class SessionInfo(BaseModel):
    """Who is talking to what. The server builds its inventory from these."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    session_id: str
    agent_id: str
    agent_name: str
    host: str
    server_id: str
    server_name: str
    transport: Transport
    target: str
    """The server's command or URL, redacted."""
    client: str | None = None
    """Tells apart several running copies of the same agent, where that is possible."""
    workspace: str | None = None
    """The name of the folder that the agent works in, without where that is."""
    ended_at: AwareDatetime | None = None
    enrolled: bool | None = None
    """Set by the server: whether the agent came with an enrollment token."""


class ToolDefinition(BaseModel):
    """A tool as its server describes it to agents, redacted."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    description: str
    input_schema: dict[str, Any]
    other: dict[str, Any]
    """The rest, such as the title and annotations. Agents see these too."""
    desc_hash: str
    """Covers the whole original definition, so that any change shows."""


class ToolList(BaseModel):
    """The answer to one ``tools/list``. Sent apart from its event, where long text is cut off."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ts: AwareDatetime
    server_id: str
    tools: list[ToolDefinition]


class EventBatch(BaseModel):
    """What the proxy hands to the store, or ``gatehold wrap`` sends to the server. Storing a batch
    again is harmless."""

    model_config = ConfigDict(extra="forbid")

    batch_id: str = Field(default_factory=new_id, pattern=r"^[0-9a-f]{32}$")
    events: list[Event] = []
    sessions: list[SessionInfo] = []
    tool_lists: list[ToolList] = []
    signals: list[Signal] = []


@dataclass(frozen=True)
class Asked:
    """What a proxy knows about a call that has to wait."""

    session: SessionInfo
    tool: str
    args_redacted: str
    args_digest: str
    """Of the original arguments, keyed so that it says nothing about them."""
    reason: str
    risk_summary: str = ""
    rule_id: str | None = None
    policy: str | None = None
    timeout_s: int | None = None
    left_out: int = 0
    """Characters of the arguments that the person does not see."""
    bound: str | None = None
    sends_to: tuple[str, ...] = ()
    earlier: tuple[Earlier, ...] = ()
