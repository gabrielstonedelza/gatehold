"""What a capture point tells the server about a change. Whole files come along so that the change
can be read in context. They stay in memory: only redacted hunks are stored."""

from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from gatehold.codeguard import diff
from gatehold.codeguard.diff import FileDiff
from gatehold.codeguard.names import CapturePoint

MAX_FILE = 4_000_000
MAX_FILES = 2_000

type Path = Annotated[str, StringConstraints(min_length=1, max_length=4_096)]
type Content = Annotated[str, StringConstraints(max_length=MAX_FILE)]
type Name = Annotated[str, StringConstraints(min_length=1, max_length=200)]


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
    commit_sha: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{7,64}$")] | None = None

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


class PromptReport(_Given):
    host: Name
    session: SessionId
    prompt: Annotated[str, StringConstraints(min_length=1, max_length=200_000)]
