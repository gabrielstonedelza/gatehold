"""Relational models (spec section 6). Events live in Parquet, see ``events.py``."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import JSON, DateTime, Dialect, String, UniqueConstraint
from sqlalchemy.types import TypeDecorator
from sqlmodel import Field, SQLModel

from gatehold.codeguard.names import (
    CapturePoint,
    CodeDecision,
    CodeMode,
    FindingSource,
    FindingStatus,
    OverrideScope,
)
from gatehold.control import (
    CapAction,
    CapMetric,
    CapScope,
    Effect,
    PinType,
    PolicyAction,
    ProfileMode,
    QuarantineAction,
    Reach,
    ReportType,
    RequestState,
    RiskLevel,
    SwitchScope,
    ToolApprovalState,
)
from gatehold.events import (
    ClientType,
    Confidence,
    PolicyMode,
    ServerStatus,
    Severity,
    Transport,
    new_id,
)

__all__ = ["ClientType", "PolicyMode", "ServerStatus"]  # also used by importers of the models


class UTCDateTime(TypeDecorator[datetime]):
    """SQLite drops time zones, so store UTC and restore the zone on load."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetimes are not allowed")
        return value.astimezone(UTC).replace(tzinfo=None)

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        return None if value is None else value.replace(tzinfo=UTC)


class StrEnumType(TypeDecorator[StrEnum]):
    """Store a StrEnum by value, and reject values outside the enum in both directions."""

    impl = String
    cache_ok = True

    def __init__(self, enum: type[StrEnum]) -> None:
        super().__init__()
        self.enum = enum

    def process_bind_param(self, value: StrEnum | None, dialect: Dialect) -> str | None:
        return None if value is None else self.enum(value).value

    def process_result_value(self, value: str | None, dialect: Dialect) -> StrEnum | None:
        return None if value is None else self.enum(value)


def now() -> datetime:
    return datetime.now(UTC)


class DetectionStatus(StrEnum):
    OPEN = "open"
    FALSE_POSITIVE = "false_positive"
    RESOLVED = "resolved"


class CaseStatus(StrEnum):
    """NIST SP 800-61 lifecycle."""

    NEW = "new"
    TRIAGE = "triage"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"


class ExporterType(StrEnum):
    WEBHOOK = "webhook"
    CEF = "cef"
    HEC = "hec"
    JSONL = "jsonl"


class Subject(StrEnum):
    """What an exporter can send."""

    DETECTIONS = "detections"
    CASES = "cases"
    MESSAGES = "messages"
    REGISTER = "register"
    """A weekly digest of agents without an owner."""
    APPROVALS = "approvals"
    """Calls that wait for a person, as they arrive."""


class Provider(StrEnum):
    ANTHROPIC = "anthropic"
    OPENAI = "openai"


class Role(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class Agent(SQLModel, table=True):
    id: str = Field(default_factory=new_id, primary_key=True)
    name: str
    client_type: ClientType = Field(default=ClientType.UNKNOWN, sa_type=StrEnumType(ClientType))
    host: str
    first_seen: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    last_seen: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    enrolled: bool | None = None
    """Whether it came with an enrollment token. Unknown if nothing asks for one."""


class Session(SQLModel, table=True):
    id: str = Field(default_factory=new_id, primary_key=True)
    agent_id: str = Field(foreign_key="agent.id", index=True)
    server_id: str = Field(foreign_key="mcpserver.id", index=True)
    started_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    ended_at: datetime | None = Field(default=None, sa_type=UTCDateTime)
    transport: Transport = Field(sa_type=StrEnumType(Transport))
    client: str | None = None
    """The running copy of the agent, where known."""
    workspace: str | None = None
    """The name of the folder that the agent works in, where known."""
    last_seen: datetime | None = Field(default=None, sa_type=UTCDateTime, index=True)


class McpServer(SQLModel, table=True):
    id: str = Field(default_factory=new_id, primary_key=True)
    name: str
    transport: Transport = Field(sa_type=StrEnumType(Transport))
    command_or_url: str
    status: ServerStatus = Field(default=ServerStatus.UNAPPROVED, sa_type=StrEnumType(ServerStatus))
    reach: Reach | None = Field(default=None, sa_type=StrEnumType(Reach))
    """Where it passes on what it is given. Nothing until an administrator says so."""
    code_host: str | None = None
    """Where its tools look for repositories, if an administrator said so: ``github.com``."""
    first_seen: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    last_seen: datetime = Field(default_factory=now, sa_type=UTCDateTime)


class Tool(SQLModel, table=True):
    """A tool with its current definition, which is also in its ``ToolVersion`` history."""

    __table_args__ = (UniqueConstraint("server_id", "name"),)

    id: str = Field(default_factory=new_id, primary_key=True)
    server_id: str = Field(foreign_key="mcpserver.id", index=True)
    name: str
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict, sa_type=JSON)
    other: dict[str, Any] = Field(default_factory=dict, sa_type=JSON)
    desc_hash: str
    version: int = 1
    approved_hash: str | None = None
    """The definition that a person approved. If it is not the current one, the tool changed."""
    first_seen: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    changed_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    last_seen: datetime = Field(default_factory=now, sa_type=UTCDateTime)


class ToolVersion(SQLModel, table=True):
    """Each distinct definition a tool has had, numbered in the order they became known."""

    __table_args__ = (UniqueConstraint("tool_id", "desc_hash"),)

    id: str = Field(default_factory=new_id, primary_key=True)
    tool_id: str = Field(foreign_key="tool.id", index=True)
    version: int
    desc_hash: str
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict, sa_type=JSON)
    other: dict[str, Any] = Field(default_factory=dict, sa_type=JSON)
    seen_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)


class ToolUse(SQLModel, table=True):
    """Which agents call which tools. By name, because an agent can call a tool that its server
    never listed."""

    agent_id: str = Field(foreign_key="agent.id", primary_key=True)
    server_id: str = Field(foreign_key="mcpserver.id", primary_key=True)
    tool_name: str = Field(primary_key=True)
    first_used: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    last_used: datetime = Field(default_factory=now, sa_type=UTCDateTime)


class Activity(SQLModel, table=True):
    """How much each agent did in each hour: the baseline for spotting unusual behavior."""

    agent_id: str = Field(foreign_key="agent.id", primary_key=True)
    hour: datetime = Field(sa_type=UTCDateTime, primary_key=True)
    calls: int = 0
    bytes_in: int = 0


class ProcessedBatch(SQLModel, table=True):
    """Batches already examined. One may arrive twice, but must not be counted twice."""

    id: str = Field(primary_key=True)
    processed_at: datetime = Field(default_factory=now, sa_type=UTCDateTime, index=True)


class Case(SQLModel, table=True):
    id: str = Field(default_factory=new_id, primary_key=True)
    title: str
    severity: Severity = Field(sa_type=StrEnumType(Severity))
    status: CaseStatus = Field(default=CaseStatus.NEW, sa_type=StrEnumType(CaseStatus))
    assignee: str | None = Field(default=None, foreign_key="user.id")
    created_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    updated_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    summary: str = ""
    ai_summary: str | None = None
    ai_summary_at: datetime | None = Field(default=None, sa_type=UTCDateTime)
    ai_summary_model: str | None = None


class Detection(SQLModel, table=True):
    id: str = Field(default_factory=new_id, primary_key=True)
    ts: datetime = Field(default_factory=now, sa_type=UTCDateTime, index=True)
    updated_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    occurrences: int = 1
    class_code: str = Field(index=True)
    rule: str = Field(index=True)
    fingerprint: str = Field(index=True)
    """The same for repetitions of the same thing, which are counted and not listed again."""
    severity: Severity = Field(sa_type=StrEnumType(Severity))
    confidence: Confidence = Field(sa_type=StrEnumType(Confidence))
    title: str
    explanation: str
    excerpt: str = ""
    """The redacted text or call that gave rise to this."""
    agent_id: str | None = Field(default=None, foreign_key="agent.id", index=True)
    server_id: str | None = Field(default=None, foreign_key="mcpserver.id")
    session_id: str | None = Field(default=None, foreign_key="session.id")
    tool_name: str | None = None
    evidence_event_ids: list[str] = Field(default_factory=list, sa_type=JSON)
    atlas_ids: list[str] = Field(default_factory=list, sa_type=JSON)
    owasp_ids: list[str] = Field(default_factory=list, sa_type=JSON)
    status: DetectionStatus = Field(
        default=DetectionStatus.OPEN, sa_type=StrEnumType(DetectionStatus)
    )
    case_id: str | None = Field(default=None, foreign_key="case.id", index=True)
    tool_approval_id: str | None = Field(default=None, foreign_key="toolapproval.id")
    """For a changed tool: the approval that it waits for."""
    code_finding_id: str | None = Field(default=None, foreign_key="codefinding.id")
    code_session_id: str | None = Field(default=None, foreign_key="codesession.id", index=True)


class CaseNote(SQLModel, table=True):
    id: str = Field(default_factory=new_id, primary_key=True)
    case_id: str = Field(foreign_key="case.id", index=True)
    author: str | None = Field(default=None, foreign_key="user.id")
    """Nobody in particular, if it was added with the administrator token."""
    body: str
    created_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)


class Policy(SQLModel, table=True):
    id: str = Field(default_factory=new_id, primary_key=True)
    name: str = Field(unique=True)
    mode: PolicyMode = Field(default=PolicyMode.MONITOR, sa_type=StrEnumType(PolicyMode))
    scope: dict[str, Any] = Field(default_factory=dict, sa_type=JSON)
    conditions: dict[str, Any] = Field(default_factory=dict, sa_type=JSON)
    action: PolicyAction = Field(sa_type=StrEnumType(PolicyAction))
    message: str = ""
    enabled: bool = True


class PolicyTest(SQLModel, table=True):
    """Policies that were tried out on recorded calls, which has to happen before they block."""

    digest: str = Field(primary_key=True)
    tested_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)


class Exporter(SQLModel, table=True):
    id: str = Field(default_factory=new_id, primary_key=True)
    name: str = Field(unique=True)
    type: ExporterType = Field(sa_type=StrEnumType(ExporterType))
    config_encrypted: bytes
    enabled: bool = True
    subjects: list[str] = Field(default_factory=list, sa_type=JSON)
    min_severity: Severity = Field(default=Severity.INFO, sa_type=StrEnumType(Severity))
    """Of the detections and cases that are sent."""
    include_excerpts: bool = False
    """Whether detections contain the redacted text that gave rise to them."""
    position: int = 0
    """The last entry of ``Outgoing`` that was dealt with."""
    lost: int = 0
    """Entries that were given up, because too many were waiting or they were too large."""
    sent_at: datetime | None = Field(default=None, sa_type=UTCDateTime)
    created_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)


class Outgoing(SQLModel, table=True):
    """Waits to be sent by the exporters, in this order. Ids are never used again."""

    __table_args__ = {"sqlite_autoincrement": True}

    id: int | None = Field(default=None, primary_key=True)
    subject: Subject = Field(sa_type=StrEnumType(Subject))
    kind: str
    items: list[dict[str, Any]] = Field(sa_type=JSON)
    """With an ``id``, ``ts`` and ``data`` each."""


class AnalystSettings(SQLModel, table=True):
    """One row at most. Without it there is no AI analyst."""

    id: int = Field(default=1, primary_key=True)
    provider: Provider = Field(sa_type=StrEnumType(Provider))
    model: str
    key_encrypted: bytes
    enabled: bool = False
    include_content: bool = False
    """Whether requests may contain redacted content, or only what Gatehold says itself."""


class User(SQLModel, table=True):
    """Accounts are switched off and not deleted, because cases and notes refer to them."""

    id: str = Field(default_factory=new_id, primary_key=True)
    email: str = Field(unique=True)
    role: Role = Field(default=Role.VIEWER, sa_type=StrEnumType(Role))
    password_hash: str | None = None
    active: bool = True
    created_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    invite_hash: str | None = None
    invite_expires: datetime | None = Field(default=None, sa_type=UTCDateTime)
    totp_secret_encrypted: bytes | None = None
    totp_confirmed_at: datetime | None = Field(default=None, sa_type=UTCDateTime)
    """Codes from an authenticator app are only asked for once one was entered correctly."""
    totp_last_step: int | None = None
    """Of the last code that was accepted. Each code works once."""
    failures: int = 0
    """Wrong passwords or codes in a row. Each one makes the next lockout longer."""
    locked_until: datetime | None = Field(default=None, sa_type=UTCDateTime)
    reports_read_until: datetime | None = Field(default=None, sa_type=UTCDateTime)
    """When the newest daily report that they opened was filed."""
    look: str | None = None
    """JSON: how the console looks for them. Missing: as an administrator set it for everyone."""


class Passkey(SQLModel, table=True):
    id: str = Field(primary_key=True)
    """The credential's own id, in base64url."""
    user_id: str = Field(foreign_key="user.id", index=True)
    name: str
    public_key: bytes
    sign_count: int = 0
    created_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    used_at: datetime | None = Field(default=None, sa_type=UTCDateTime)


class LoginSession(SQLModel, table=True):
    """Someone who is logged in. Only a hash is kept of the token that proves it."""

    token_hash: str = Field(primary_key=True)
    user_id: str = Field(foreign_key="user.id", index=True)
    created_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    used_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    stepped_up_at: datetime | None = Field(default=None, sa_type=UTCDateTime)
    """When the person last proved again who they are, with a passkey or a code."""


class AuditLog(SQLModel, table=True):
    """Hash chain, so rows are ordered by an integer id rather than a random one."""

    id: int | None = Field(default=None, primary_key=True)
    ts: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    actor: str
    action: str
    target: str = Field(index=True)
    detail: dict[str, Any] = Field(default_factory=dict, sa_type=JSON)
    hash_prev: str
    hash: str


# --- Identity (addendum 01, section 6)


class RecoveryCode(SQLModel, table=True):
    """For someone who lost their passkeys and authenticator app. Each works once."""

    id: str = Field(default_factory=new_id, primary_key=True)
    user_id: str = Field(foreign_key="user.id", index=True)
    code_hash: str
    created_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    used_at: datetime | None = Field(default=None, sa_type=UTCDateTime)


class ApiToken(SQLModel, table=True):
    """For scripts and the command line. Shown once, then only a hash is kept."""

    id: str = Field(default_factory=new_id, primary_key=True)
    user_id: str = Field(foreign_key="user.id", index=True)
    name: str
    token_hash: str = Field(unique=True)
    scopes: list[str] = Field(default_factory=list, sa_type=JSON)
    created_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    expires_at: datetime | None = Field(default=None, sa_type=UTCDateTime)
    last_used_at: datetime | None = Field(default=None, sa_type=UTCDateTime)
    revoked_at: datetime | None = Field(default=None, sa_type=UTCDateTime)


class EnrollmentToken(SQLModel, table=True):
    """Proves which agent is calling. The agent's identity comes from this, not from the name
    that its client gives."""

    id: str = Field(default_factory=new_id, primary_key=True)
    agent_name: str
    agent_id: str | None = Field(default=None, foreign_key="agent.id", index=True)
    """Known once the token was first used."""
    token_hash: str = Field(unique=True)
    created_by: str
    created_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    expires_at: datetime | None = Field(default=None, sa_type=UTCDateTime)
    used_at: datetime | None = Field(default=None, sa_type=UTCDateTime)
    revoked_at: datetime | None = Field(default=None, sa_type=UTCDateTime)


# --- Access control (addendum 01, sections 3 and 5)


class AgentProfile(SQLModel, table=True):
    """What one agent may do. Every agent has exactly one."""

    id: str = Field(default_factory=new_id, primary_key=True)
    agent_id: str = Field(foreign_key="agent.id", unique=True)
    mode: ProfileMode = Field(default=ProfileMode.LEARNING, sa_type=StrEnumType(ProfileMode))
    template_id: str | None = None
    created_by: str | None = None
    updated_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    version: int = 1


class ProfileRule(SQLModel, table=True):
    """One line of a profile. Rules are tried in order of ``position``."""

    id: str = Field(default_factory=new_id, primary_key=True)
    profile_id: str = Field(foreign_key="agentprofile.id", index=True)
    position: int = 0
    effect: Effect = Field(sa_type=StrEnumType(Effect))
    server: str = "*"
    """A server's name, or a pattern with ``*``."""
    tools: list[str] = Field(default_factory=list, sa_type=JSON)
    """Tool names, or patterns with ``*``."""
    arg_constraints: dict[str, Any] = Field(default_factory=dict, sa_type=JSON)
    data_scopes: list[str] = Field(default_factory=list, sa_type=JSON)
    destinations: dict[str, Any] = Field(default_factory=dict, sa_type=JSON)
    approval_timeout_s: int | None = None
    """For ``require_approval``: how long to wait. The setting's value if not given."""


class ToolApproval(SQLModel, table=True):
    """Whether a person accepted one version of a tool."""

    __table_args__ = (UniqueConstraint("tool_id", "tool_version_id"),)

    id: str = Field(default_factory=new_id, primary_key=True)
    tool_id: str = Field(foreign_key="tool.id", index=True)
    tool_version_id: str = Field(foreign_key="toolversion.id")
    state: ToolApprovalState = Field(
        default=ToolApprovalState.PENDING, sa_type=StrEnumType(ToolApprovalState)
    )
    created_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    decided_by: str | None = None
    decided_at: datetime | None = Field(default=None, sa_type=UTCDateTime)
    note: str = ""


class ApprovalRequest(SQLModel, table=True):
    """A call that waits for a person to allow it."""

    id: str = Field(default_factory=new_id, primary_key=True)
    ts: datetime = Field(default_factory=now, sa_type=UTCDateTime, index=True)
    agent_id: str = Field(foreign_key="agent.id", index=True)
    session_id: str
    """Not a foreign key: the call can come before its session is stored."""
    server_id: str | None = Field(default=None, foreign_key="mcpserver.id")
    """Missing if it is a change to code that waits, and not a call to a server."""
    code_change_id: str | None = Field(default=None, foreign_key="codechange.id")
    tool_name: str
    args_redacted: str = ""
    args_digest: str = Field(index=True)
    """Of the original arguments, so that a retry of the same call can be recognized."""
    reason: str
    risk_summary: str = ""
    rule_id: str | None = None
    policy: str | None = None
    state: RequestState = Field(default=RequestState.PENDING, sa_type=StrEnumType(RequestState))
    for_session: bool = False
    """Approved for the rest of the session, not only once."""
    decided_by: str | None = None
    decided_at: datetime | None = Field(default=None, sa_type=UTCDateTime)
    timeout_s: int = 120
    used_at: datetime | None = Field(default=None, sa_type=UTCDateTime)
    """When an approval that was given once was used up."""
    left_out: int = 0
    """Characters of the arguments that are not in ``args_redacted``."""
    bound: str | None = None
    """If set, an approval only covers calls with the same value."""
    sends_to: list[str] = Field(default_factory=list, sa_type=JSON)
    earlier: list[dict[str, Any]] = Field(default_factory=list, sa_type=JSON)
    """The reads before this call, because of which it waits."""


class UsageCap(SQLModel, table=True):
    id: str = Field(default_factory=new_id, primary_key=True)
    scope: CapScope = Field(sa_type=StrEnumType(CapScope))
    agent_id: str | None = Field(default=None, foreign_key="agent.id", index=True)
    metric: CapMetric = Field(sa_type=StrEnumType(CapMetric))
    window_s: int
    limit: int
    action: CapAction = Field(default=CapAction.ALERT, sa_type=StrEnumType(CapAction))
    enabled: bool = True


class KillSwitch(SQLModel, table=True):
    """Engaged while ``released_at`` is not set."""

    id: str = Field(default_factory=new_id, primary_key=True)
    scope: SwitchScope = Field(sa_type=StrEnumType(SwitchScope))
    target_id: str | None = None
    """The server, agent or session. Nothing for the global switch."""
    reason: str = ""
    engaged_by: str
    engaged_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    released_by: str | None = None
    released_at: datetime | None = Field(default=None, sa_type=UTCDateTime, index=True)


class ServerPin(SQLModel, table=True):
    """What a server has to be. ``gatehold wrap`` creates one, which a person confirms."""

    id: str = Field(default_factory=new_id, primary_key=True)
    server_id: str = Field(foreign_key="mcpserver.id", index=True)
    pin_type: PinType = Field(sa_type=StrEnumType(PinType))
    pin_value: str
    allowed_source: dict[str, Any] = Field(default_factory=dict, sa_type=JSON)
    enforced: bool = False
    created_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    confirmed_by: str | None = None
    confirmed_at: datetime | None = Field(default=None, sa_type=UTCDateTime)


class AgentRegister(SQLModel, table=True):
    """Who answers for an agent, and why it exists."""

    agent_id: str = Field(foreign_key="agent.id", primary_key=True)
    owner_user_id: str | None = Field(default=None, foreign_key="user.id")
    purpose: str = ""
    business_unit: str = ""
    risk_level: RiskLevel | None = Field(default=None, sa_type=StrEnumType(RiskLevel))
    data_categories: list[str] = Field(default_factory=list, sa_type=JSON)
    review_due_at: datetime | None = Field(default=None, sa_type=UTCDateTime)
    last_reviewed_at: datetime | None = Field(default=None, sa_type=UTCDateTime)


class QuarantineEvent(SQLModel, table=True):
    """A tool result that was changed before the agent saw it. Only a hash of the original."""

    id: str = Field(default_factory=new_id, primary_key=True)
    ts: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    event_id: str = Field(index=True)
    detection_id: str | None = Field(default=None, foreign_key="detection.id")
    server_id: str = Field(foreign_key="mcpserver.id")
    action: QuarantineAction = Field(sa_type=StrEnumType(QuarantineAction))
    original_hash: str


class Option(SQLModel, table=True):
    """A setting that is changed in the console rather than in the configuration."""

    key: str = Field(primary_key=True)
    value: str
    updated_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    updated_by: str | None = None


class Grant(SQLModel, table=True):
    """An extra rule for an agent, for a while (addendum 01, A8). Its effect is always allow."""

    id: str = Field(default_factory=new_id, primary_key=True)
    agent_id: str = Field(foreign_key="agent.id", index=True)
    rule: dict[str, Any] = Field(sa_type=JSON)
    """The same shape as a profile rule."""
    starts_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    expires_at: datetime = Field(sa_type=UTCDateTime, index=True)
    reason: str
    approved_by: str
    approval_request_id: str | None = None
    """Set if a person approved a held call for an hour."""
    revoked_at: datetime | None = Field(default=None, sa_type=UTCDateTime)
    revoked_by: str | None = None


class SimulationRun(SQLModel, table=True):
    """Attack scenarios replayed through the decision pipeline (addendum 01, A12)."""

    id: str = Field(default_factory=new_id, primary_key=True)
    ts: datetime = Field(default_factory=now, sa_type=UTCDateTime, index=True)
    scenario_ids: list[str] = Field(default_factory=list, sa_type=JSON)
    agent: str | None = None
    results: dict[str, Any] = Field(default_factory=dict, sa_type=JSON)
    triggered_by: str


class Report(SQLModel, table=True):
    """A compliance evidence report that was generated (addendum 01, A13)."""

    id: str = Field(default_factory=new_id, primary_key=True)
    type: ReportType = Field(sa_type=StrEnumType(ReportType))
    period: str
    """``<from>..<to>``, as dates."""
    generated_at: datetime = Field(default_factory=now, sa_type=UTCDateTime, index=True)
    generated_by: str
    file_path: str
    """Relative to the data directory."""


# --- Code Guard (addendum 02, section 8)


class Repo(SQLModel, table=True):
    """A directory on one computer in which code is checked."""

    id: str = Field(default_factory=new_id, primary_key=True)
    name: str
    host: str
    root_path_hash: str = Field(unique=True)
    """Of the computer and the path, which itself is not kept: it often has a person's name."""
    remote_url: str | None = None
    """Without any credentials."""
    mode: CodeMode = Field(default=CodeMode.STRICT, sa_type=StrEnumType(CodeMode))
    engines_available: dict[str, Any] = Field(default_factory=dict, sa_type=JSON)
    created_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    last_seen: datetime = Field(default_factory=now, sa_type=UTCDateTime)


class CodeSession(SQLModel, table=True):
    """One conversation with a coding agent. Not a ``Session``, which is with one MCP server."""

    __table_args__ = (UniqueConstraint("agent_id", "client_session"),)

    id: str = Field(default_factory=new_id, primary_key=True)
    agent_id: str = Field(foreign_key="agent.id", index=True)
    client_session: str
    """The agent's own id for it."""
    started_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    last_seen: datetime = Field(default_factory=now, sa_type=UTCDateTime)


class TaskPrompt(SQLModel, table=True):
    """What a person asked a coding agent to do, redacted."""

    id: str = Field(default_factory=new_id, primary_key=True)
    session_id: str = Field(foreign_key="codesession.id", index=True)
    ts: datetime = Field(default_factory=now, sa_type=UTCDateTime, index=True)
    prompt_redacted: str
    """Emptied after the retention time, like the diffs."""
    keywords: list[str] = Field(default_factory=list, sa_type=JSON)


class CodeChange(SQLModel, table=True):
    """One file changed once. These make up the ledger: the diff goes after the retention time,
    the rest stays."""

    id: str = Field(default_factory=new_id, primary_key=True)
    reference: str = Field(unique=True)
    """``CG-`` and a few characters, for people and agents to quote."""
    ts: datetime = Field(default_factory=now, sa_type=UTCDateTime, index=True)
    repo_id: str = Field(foreign_key="repo.id", index=True)
    agent_id: str | None = Field(default=None, foreign_key="agent.id", index=True)
    """Missing for a commit that nobody can be named for."""
    session_id: str | None = Field(default=None, foreign_key="codesession.id", index=True)
    task_prompt_id: str | None = Field(default=None, foreign_key="taskprompt.id")
    capture_point: CapturePoint = Field(sa_type=StrEnumType(CapturePoint))
    branch: str | None = None
    commit_sha: str | None = Field(default=None, index=True)
    file_path: str
    """Relative to the repository, or ``~/...`` or absolute if outside."""
    old_path: str | None = None
    """If the file was renamed."""
    kind: str
    """``added``, ``modified``, ``deleted`` or ``renamed``."""
    lines_added: int = 0
    lines_removed: int = 0
    hunk_hash: str = Field(index=True)
    """Of the redacted lines that changed, so that a change can be recognized in a commit.
    Does not prove that two changes are equal."""
    diff_redacted: str = ""
    zones: list[str] = Field(default_factory=list, sa_type=JSON)
    decision: CodeDecision = Field(
        default=CodeDecision.ALLOWED, sa_type=StrEnumType(CodeDecision), index=True
    )
    approval_request_id: str | None = None
    content_digest: str | None = Field(default=None, index=True)
    """Of the complete original change, with a key that is not in the database. A change is only
    let through because of an approval if this is the same."""
    approved_lines: list[str] = Field(default_factory=list, sa_type=JSON)
    """Such digests of the lines that a person approved, to recognize them in a commit."""
    review_id: str | None = Field(default=None, foreign_key="codereview.id", index=True)


class CodeReview(SQLModel, table=True):
    """What the AI reviewer said about changes that an agent made one after the other (addendum 02,
    section 6). Advice only: nothing is allowed or blocked because of it."""

    id: str = Field(default_factory=new_id, primary_key=True)
    ts: datetime = Field(default_factory=now, sa_type=UTCDateTime, index=True)
    session_id: str = Field(foreign_key="codesession.id", index=True)
    model: str
    characters: int = 0
    """Sent. None if it did not come to that."""
    in_scope: bool | None = None
    """Whether the changes are what the task asked for. Missing if there is no answer."""
    confidence: Confidence | None = Field(default=None, sa_type=StrEnumType(Confidence))
    discarded: int = 0
    """Claims that were not about lines of the changes, and so were dropped."""
    problem: str | None = None
    """Why there is no answer."""


class CodeFinding(SQLModel, table=True):
    id: str = Field(default_factory=new_id, primary_key=True)
    change_id: str = Field(foreign_key="codechange.id", index=True)
    class_code: str = Field(index=True)
    rule_id: str
    severity: Severity = Field(sa_type=StrEnumType(Severity))
    confidence: Confidence = Field(sa_type=StrEnumType(Confidence))
    line_start: int | None = None
    line_end: int | None = None
    explanation: str
    item: str | None = None
    """The package, host or rule of a scanner that it is about, if any."""
    ai_note: str | None = None
    """What the AI reviewer said about the same lines. It then counts for more."""
    fix_hint: str = ""
    cwe_ids: list[str] = Field(default_factory=list, sa_type=JSON)
    attack_ids: list[str] = Field(default_factory=list, sa_type=JSON)
    source: FindingSource = Field(sa_type=StrEnumType(FindingSource))
    status: FindingStatus = Field(default=FindingStatus.OPEN, sa_type=StrEnumType(FindingStatus))


class ProjectCheck(SQLModel, table=True):
    """A whole folder was checked with ``gatehold scan``. Has what was found, and no code."""

    id: str = Field(default_factory=new_id, primary_key=True)
    ts: datetime = Field(default_factory=now, sa_type=UTCDateTime, index=True)
    repo_id: str = Field(foreign_key="repo.id", index=True)
    files: int
    binary: int = 0
    folders: list[str] = Field(default_factory=list, sa_type=JSON)
    unread: list[str] = Field(default_factory=list, sa_type=JSON)
    unread_count: int = 0
    serious: int = 0
    """What is hardly ever right."""
    other: int = 0
    findings: list[dict[str, Any]] = Field(default_factory=list, sa_type=JSON)
    """Each with a path, rule, line and why. The worst first, and not all if there are many."""


class PackageCheck(SQLModel, table=True):
    """What the registries said about a package. Asked again after a day."""

    id: str = Field(primary_key=True)
    """Ecosystem, name and version."""
    checked_at: datetime = Field(default_factory=now, sa_type=UTCDateTime, index=True)
    result: dict[str, Any] = Field(default_factory=dict, sa_type=JSON)


class Override(SQLModel, table=True):
    """A person let a change happen that a rule had blocked."""

    id: str = Field(default_factory=new_id, primary_key=True)
    ts: datetime = Field(default_factory=now, sa_type=UTCDateTime, index=True)
    change_id: str = Field(foreign_key="codechange.id", index=True)
    scope: OverrideScope = Field(sa_type=StrEnumType(OverrideScope))
    reason: str
    actor: str
    rules: list[str] = Field(default_factory=list, sa_type=JSON)
    used_at: datetime | None = Field(default=None, sa_type=UTCDateTime)


class CodeGuardConfig(SQLModel, table=True):
    """What is accepted in a repository although a rule objects."""

    repo_id: str = Field(foreign_key="repo.id", primary_key=True)
    allow_domains: list[str] = Field(default_factory=list, sa_type=JSON)
    allow_packages: list[str] = Field(default_factory=list, sa_type=JSON)
    suppressions: list[dict[str, Any]] = Field(default_factory=list, sa_type=JSON)
    """Each with a rule, a path, a reason and an expiry."""
    updated_at: datetime = Field(default_factory=now, sa_type=UTCDateTime)
    updated_by: str | None = None
