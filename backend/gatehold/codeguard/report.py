"""What a capture point tells the server about a change. Whole files come along so that the change
can be read in context. They stay in memory: only redacted hunks are stored."""

from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from gatehold.codeguard import diff
from gatehold.codeguard.diff import FileDiff
from gatehold.codeguard.names import CapturePoint

MAX_FILE = 4_000_000
MAX_FILES = 2_000

type Path = Annotated[str, StringConstraints(min_length=1, max_length=4_096)]
type Content = Annotated[str, StringConstraints(max_length=MAX_FILE)]
type Name = Annotated[str, StringConstraints(min_length=1, max_length=200)]
type Commit = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{7,64}$")]
type Text = Annotated[str, StringConstraints(max_length=1_000)]


class _Given(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RepoInfo(_Given):
    root: Path
    """Where it is on that computer. Only its hash is kept."""
    host: Name
    home: Path | None = None
    """The person's home directory, so that paths in it can be kept without their name."""
    checkout_of: Path | None = None
    """For a further checkout (``git worktree``): where the first one is. They are one repository,
    with one mode."""
    name: Name | None = None
    remote_url: Annotated[str, StringConstraints(max_length=2_000)] | None = None
    branch: Annotated[str, StringConstraints(max_length=500)] | None = None


class SessionId(_Given):
    agent_name: Name = "claude-code"
    """As the agent calls itself to MCP servers, so that it is one agent to Gatehold."""
    client_session: Name


class Edit(_Given):
    old: Content
    new: Content
    everywhere: bool = False


class FileReport(_Given):
    """Either the file before and after, or the file before and the edits."""

    path: Path
    old_path: Path | None = None
    before: Content | None = None
    """Missing if the file does not exist yet."""
    after: Content | None = None
    """Missing if the file is deleted."""
    edits: list[Edit] = Field(default=[], max_length=1_000)

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.edits and self.after is not None:
            raise ValueError("give either edits or after")
        if not self.edits and self.before is None and self.after is None:
            raise ValueError("give before, after or edits")
        return self

    def changes(self) -> list[tuple[FileDiff, str | None, str | None]]:
        """Each with the texts that it compares."""
        if not self.edits:
            return [self._compared(self.before, self.after)]
        text = self.before or ""
        for edit in self.edits:
            result = diff.edited(text, edit.old, edit.new, everywhere=edit.everywhere)
            if result is None:
                # The file is not as the agent thinks. What it wants to write is still worth
                # looking at, piece by piece, with line numbers that count from the piece.
                return [self._compared(one.old, one.new) for one in self.edits]
            text = result
        return [self._compared(self.before, text)]

    def _compared(
        self, before: str | None, after: str | None
    ) -> tuple[FileDiff, str | None, str | None]:
        return diff.compute(self.path, before, after, old_path=self.old_path), before, after


class Leak(_Given):
    """Where Gitleaks found a credential. Never which."""

    path: Path
    line: Annotated[int, Field(ge=1)]
    rule: Name


class ChangeReport(_Given):
    repo: RepoInfo
    capture_point: CapturePoint
    stage: Literal["proposed", "check", "done"] = "proposed"
    """``proposed``: it can still be blocked. ``check``: the same, but only what is blocked is
    recorded, because the rest is reported again once it happened. ``done``: it happened."""
    session: SessionId | None = None
    """Missing if no agent is known to have made the change."""
    files: list[FileReport] = Field(default=[], max_length=MAX_FILES)
    diff: Annotated[str, StringConstraints(max_length=16_000_000)] | None = None
    """Instead of files: what ``git diff`` wrote."""
    commit_sha: Commit | None = None
    leaks: list[Leak] = Field(default=[], max_length=500)

    def changes(self) -> list[tuple[FileDiff, str | None, str | None]]:
        """Raises ``DiffError`` if the diff cannot be read."""
        found = [change for file in self.files for change in file.changes()]
        if self.diff is not None:
            found += [(file, None, None) for file in diff.parse(self.diff)]
        return [
            (file, before, after)
            for file, before, after in found
            if file.hunks or file.binary or file.mode or file.kind != "modified"
        ]


class CommandReport(_Given):
    """A shell command that an agent is about to run."""

    repo: RepoInfo
    session: SessionId
    call_id: Name
    cwd: Path
    command: Annotated[str, StringConstraints(min_length=1, max_length=1_000_000)]
    snapshot: dict[Path, Content] = Field(default={}, max_length=MAX_FILES)
    """Files that differ from the last commit, as they are now. They stay in memory until the
    command is done, to tell what it changed."""


class Reading(_Given):
    """What the agent got before, as the notes of its window say it."""

    ts: float
    server_id: Name
    server: Name
    tool: Name
    tags: list[Name] = Field(max_length=100)
    of: Annotated[str, StringConstraints(max_length=64)]
    event: Annotated[str, StringConstraints(max_length=64)] | None = None
    partial: bool = False


class PushTo(_Given):
    """Worked out as git does it."""

    addresses: list[Name] = Field(max_length=20)
    commits: list[Name] = Field(max_length=20)
    runs: bool = False
    """Whether it changes what a code host runs by itself, such as a workflow."""


class SessionStart(_Given):
    """Claude Code begins, or goes on with, a session."""

    host: Name
    session: SessionId


class CallReport(_Given):
    """A call of one of the agent's own tools that can send something, before it is made."""

    repo: RepoInfo
    session: SessionId
    cwd: Path
    tool: Name
    given: dict[str, Any]
    window: Annotated[str, StringConstraints(max_length=100)]
    before: list[Reading] = Field(default=[], max_length=20_000)
    lost: bool = False
    """The notes were changed or cannot be read."""
    unknown: bool = False
    """Nobody can tell which window this is."""
    folder: Annotated[str, StringConstraints(max_length=4_096)] = ""
    """Where the notes are."""
    files: dict[Name, Name] = Field(default={}, max_length=100)
    """That the call names, with a digest of what is in them."""
    push: PushTo | None = None
    """Where a ``git push`` goes. Missing if the hook cannot tell."""


class AfterFile(_Given):
    path: Path
    """As in the snapshot."""
    committed: Content | None = None
    """In the last commit before the command. Missing if it was not in it."""
    after: Content | None = None


class CommandDone(_Given):
    repo: RepoInfo
    session: SessionId
    call_id: Name
    files: list[AfterFile] = Field(max_length=MAX_FILES)


class ReadingReport(_Given):
    """What an agent got to read through one of its own tools."""

    host: Name
    session: SessionId
    tool: Name
    source: Annotated[str, StringConstraints(max_length=4_096)] = ""
    """The file, address or command."""
    text: Annotated[str, StringConstraints(max_length=2_000_000)]
    given: dict[str, Any] | None = None
    """What the tool was asked for. Nothing of it is kept."""
    failed: bool = False


class EngineState(_Given):
    """Of a scanner on the developer's computer."""

    state: Literal["ready", "missing", "off", "failed"]
    """``off``: an administrator does not want package names to be looked up."""
    version: Annotated[str, StringConstraints(max_length=40)] | None = None
    problem: Text | None = None
    ran: bool = False


type Engines = dict[Literal["semgrep", "osv-scanner", "gitleaks"], EngineState]


class ScanStart(_Given):
    repo: RepoInfo
    engines: Engines


class EngineFinding(_Given):
    engine: Literal["semgrep", "osv-scanner", "gitleaks"]
    rule: Name
    path: Path
    line_start: Annotated[int, Field(ge=1)] | None = None
    line_end: Annotated[int, Field(ge=1)] | None = None
    message: Text = ""
    severity: Literal["high", "medium", "low"] = "medium"
    confidence: Literal["high", "medium", "low"] = "medium"
    cwe: list[Annotated[str, StringConstraints(pattern=r"^CWE-\d{1,5}$")]] = Field(
        default=[], max_length=10
    )
    package: Annotated[str, StringConstraints(max_length=300)] = ""
    version: Annotated[str, StringConstraints(max_length=100)] = ""
    ids: list[Annotated[str, StringConstraints(pattern=r"^[\w.:-]{1,60}$")]] = Field(
        default=[], max_length=20
    )


class ScanReport(_Given):
    """What the scanners found in a commit, or in what an agent changed since the last one."""

    repo: RepoInfo
    session: SessionId | None = None
    commit_sha: Commit | None = None
    engines: Engines
    findings: list[EngineFinding] = Field(default=[], max_length=1_500)


class PromptReport(_Given):
    host: Name
    session: SessionId
    prompt: Annotated[str, StringConstraints(min_length=1, max_length=200_000)]


class ProjectFinding(_Given):
    path: Path
    rule: Name
    line: Annotated[int, Field(ge=1)] | None = None
    why: Text


class ProjectReport(_Given):
    """What ``gatehold scan`` found in a whole folder. Has no code."""

    repo: RepoInfo
    files: Annotated[int, Field(ge=0)]
    binary: Annotated[int, Field(ge=0)] = 0
    folders: list[Path] = Field(default=[], max_length=50)
    """That were left out."""
    unread: list[Path] = Field(default=[], max_length=50)
    unread_count: Annotated[int, Field(ge=0)] = 0
    serious: Annotated[int, Field(ge=0)]
    other: Annotated[int, Field(ge=0)]
    findings: list[ProjectFinding] = Field(default=[], max_length=500)
    """The worst first. There can be more than are sent."""
