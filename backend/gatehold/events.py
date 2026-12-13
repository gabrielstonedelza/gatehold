"""The recorded form of an MCP message. Kept free of storage imports, so that ``gatehold wrap``
starts quickly."""

from enum import StrEnum
from uuid import uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field


def new_id() -> str:
    return uuid4().hex


class Direction(StrEnum):
    """Whether the message asks something (requests and notifications) or answers a request.
    Either side can ask: a server may, for example, send ``sampling/createMessage``."""

    REQUEST = "request"
    RESPONSE = "response"


class Decision(StrEnum):
    ALLOW = "allow"
    ALERT = "alert"
    BLOCK = "block"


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


class EventBatch(BaseModel):
    """What ``gatehold wrap`` sends to the server. Resending a batch is harmless."""

    model_config = ConfigDict(extra="forbid")

    batch_id: str = Field(default_factory=new_id, pattern=r"^[0-9a-f]{32}$")
    events: list[Event]
