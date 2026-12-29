"""Pull requests (capture point C4): what ``gatehold review --pr`` checks.

With a Gatehold server, the diff goes to it: the repository's mode, exceptions and approvals hold,
and the change is in the ledger. Without one, the same rules run here, in strict mode unless told
otherwise, and nothing leaves the computer.

A pull request is checked as if an agent wrote it: the check cannot tell, and agents without hooks
are what it is for.
"""

import contextlib
import os
import subprocess
from dataclasses import dataclass, field
from typing import Any

from gatehold.codeguard import content, diff, evidence
from gatehold.codeguard.content.code import SECRET, TEST_SECRET
from gatehold.codeguard.names import CodeDecision, CodeMode
from gatehold.codeguard.rules import Action, Found, action_in, check_path

MAX_DIFF = 15_000_000
"""As for the git hooks."""
_DIFF = ("--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/", "-M")
_STOPS = (CodeDecision.BLOCKED, CodeDecision.WAITING)
_BASES = ("origin/HEAD", "origin/main", "origin/master", "main", "master")


class ReviewError(Exception):
    """Said as it is, to the person or in the log of the check."""


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    title: str
    why: str
    advice: str
    line: int | None = None

    @classmethod
    def of(cls, found: Found) -> "Finding":
        rule = found.rule
        return cls(rule.id, rule.severity, rule.title, found.why, rule.advice, found.line)


@dataclass(frozen=True)
class Checked:
    path: str
    decision: CodeDecision
    findings: list[Finding] = field(default_factory=list)
    reference: str | None = None
    """On the server, to approve or override it in the console."""

    @property
    def stops(self) -> bool:
        return self.decision in _STOPS


@dataclass(frozen=True)
class Review:
    mode: CodeMode
    files: list[Checked]
    server: str | None = None
    """Where it was checked, if not here."""
    guide: str = ""

    @property
    def blocked(self) -> bool:
        return any(one.stops for one in self.files)


# --- What changed


def _git(root: str, *arguments: str) -> bytes:
    try:
        done = subprocess.run(  # noqa: S603
            ["git", "-c", "core.quotePath=false", *arguments],  # noqa: S607
            cwd=root,
            capture_output=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise ReviewError(f"git could not run: {error}") from None
    if done.returncode != 0:
        said = done.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ReviewError(said[-1] if said else f"git {arguments[0]} failed")
    return done.stdout


def _exists(root: str, name: str) -> bool:
    try:
        _git(root, "rev-parse", "--verify", "--quiet", f"{name}^{{commit}}")
    except ReviewError:
        return False
    return True


def base_of(root: str, given: str | None = None) -> str:
    """The branch that the pull request goes into, or where it starts from."""
    if given:
        if not _exists(root, given):
            raise ReviewError(
                f"{given} is not in this checkout. Fetch it, or check out with fetch-depth: 0."
            )
        return given
    if (name := os.environ.get("GITHUB_BASE_REF")) and _exists(root, f"origin/{name}"):
        return f"origin/{name}"
    # GitHub checks out a merge of the pull request into its branch, whose first parent that is.
    parents = _git(root, "rev-list", "--parents", "--max-count=1", "HEAD").split()
    if len(parents) == 3:
        return "HEAD^1"
    for name in _BASES:
        if _exists(root, name):
            return name
    raise ReviewError("say which branch the pull request goes into, such as --base origin/main.")


def changes(root: str, base: str, head: str = "HEAD") -> str:
    """What the pull request changes: from where it left its branch, so that what the branch
    got since does not count."""
    between = [base, head] if base == "HEAD^1" else [f"{base}...{head}"]
    try:
        found = _git(root, "diff", *_DIFF, *between)
    except ReviewError as error:
        if "merge base" in str(error):
            raise ReviewError(
                f"{base} and {head} have no commit in common here. Check out with fetch-depth: 0."
            ) from None
        raise
    if len(found) > MAX_DIFF:
        raise ReviewError("the pull request is too large to check")
    return found.decode("utf-8", "replace")


# --- Checked here


def alone(text: str, mode: CodeMode = CodeMode.STRICT) -> Review:
    """The rules that need no server. Package lookups and scanners are left to the server and the
    developers' computers."""
    budget = content.Budget()
    files = []
    for file in diff.parse(text):
        if not (file.hunks or file.binary or file.mode or file.kind != "modified"):
            continue
        names = [file.path, *([file.old_path] if file.old_path else [])]
        found = [one for name in names if (one := check_path(name))]
        change = content.Change(file.path, file)
        found += budget.check(change)
        if kinds := evidence.collect(file).credentials:
            rule = TEST_SECRET if change.is_test else SECRET
            what = ", ".join(sorted(kinds)).replace("_", " ")
            found.append(Found(rule, f"it adds what looks like a credential ({what})", file.path))
        found.sort(key=lambda one: -one.rule.action)
        stops = any(action_in(mode, one.rule) > Action.ALERT for one in found)
        decision = CodeDecision.BLOCKED if stops else CodeDecision.ALLOWED
        files.append(Checked(file.path, decision, [Finding.of(one) for one in found]))
    return Review(mode, files)


# --- Checked by a server


def repository(root: str) -> dict[str, Any]:
    """The same repository for each run of the check, whichever computer runs it."""
    name = os.environ.get("GITHUB_REPOSITORY")
    if name:
        server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
        found: dict[str, Any] = {
            "root": f"/{name}",
            "host": "github-actions",
            "name": name.rpartition("/")[2][:200],
            "remote_url": f"{server}/{name}",
        }
        if branch := os.environ.get("GITHUB_HEAD_REF"):
            found["branch"] = branch[:500]
        return found
    import socket

    found = {"root": root, "host": socket.gethostname()}
    with contextlib.suppress(ReviewError):
        found["remote_url"] = _git(root, "remote", "get-url", "origin").decode().strip()[:2_000]
    return found


def on_server(text: str, root: str, url: str, token: str) -> Review:
    import httpx2

    body = {"repo": repository(root), "capture_point": "C4", "stage": "proposed", "diff": text}
    address = f"{url.rstrip('/')}/api/code/changes"
    try:
        answer = httpx2.post(
            address, json=body, headers={"Authorization": f"Bearer {token}"}, timeout=120
        )
    except httpx2.HTTPError as error:
        raise ReviewError(f"Gatehold cannot be reached at {url} ({type(error).__name__})") from None
    if answer.status_code in (401, 403):
        raise ReviewError("Gatehold refused the token. Give the ingest token of that server.")
    if answer.status_code == 422:
        raise ReviewError("Gatehold could not read this diff")
    if answer.status_code != 200:
        raise ReviewError(f"Gatehold answered {answer.status_code}")
    verdict = answer.json()
    files = [
        Checked(
            one["path"],
            CodeDecision(one["decision"]),
            [Finding(**point) for point in one.get("findings", [])],
            one.get("reference"),
        )
        for one in verdict["changes"]
    ]
    return Review(CodeMode(verdict["mode"]), files, url, str(verdict.get("guide", "")))


# --- Said


def _escaped(text: str, *, property: bool = False) -> str:
    """For GitHub's workflow commands, which otherwise end at a line break."""
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if property else text


_WORDS = {
    CodeDecision.BLOCKED: "blocked",
    CodeDecision.WAITING: "needs approval",
    CodeDecision.APPROVED: "approved",
    CodeDecision.OVERRIDDEN: "allowed by a person",
    CodeDecision.ALLOWED: "allowed",
}


def report(review: Review) -> str:
    """For the log of the check, and for a person."""
    where = f"by {review.server}" if review.server else "here, without a Gatehold server"
    out = [f"Gatehold checked {len(review.files)} files {where}, in {review.mode} mode."]
    for one in review.files:
        if not one.findings and not one.stops:
            continue
        reference = f" ({one.reference})" if one.reference else ""
        out.append(f"\n{one.path}: {_WORDS[one.decision]}{reference}")
        for point in one.findings:
            out.append(f"  {point.rule} [{point.severity}] {point.why}. {point.advice}")
    stopped = [one for one in review.files if one.stops]
    if stopped:
        out.append(f"\n{len(stopped)} of the files stop this pull request.")
        if review.server and any(one.reference for one in stopped):
            out.append(
                "If a change is right, a person approves or overrides it in the console of "
                "Gatehold, under Code, and runs this check again."
            )
        out.append(
            f"Why, and what to do: {review.guide}"
            if review.guide
            else "Why, and what to do: 'Why was my change blocked?' in the Gatehold documentation."
        )
    else:
        out.append("\nNothing stops this pull request.")
    return "\n".join(out)


def annotations(review: Review) -> list[str]:
    """GitHub shows these beside the lines of the pull request."""
    out = []
    for one in review.files:
        level = "error" if one.stops else "warning"
        for point in one.findings:
            properties = f"file={_escaped(one.path, property=True)}"
            if point.line:
                properties += f",line={point.line}"
            title = _escaped(f"{point.rule}: {point.title}", property=True)
            message = _escaped(f"{point.why}. {point.advice}")
            out.append(f"::{level} {properties},title={title}::{message}")
    return out


def summary(review: Review) -> str:
    """Markdown for the page of the check."""
    rows = [one for one in review.files if one.findings or one.stops]
    head = "Gatehold: **blocked**" if review.blocked else "Gatehold: nothing stops this"
    out = [f"### {head}", "", f"{len(review.files)} files, {review.mode} mode.", ""]
    if rows:
        out += ["| File | Decision | Findings |", "|---|---|---|"]
        for one in rows:
            found = "<br>".join(
                f"`{point.rule}` {point.why.replace('|', '\\|')}" for point in one.findings
            )
            path = one.path.replace("|", "\\|")
            out.append(f"| `{path}` | {_WORDS[one.decision]} | {found or 'none'} |")
    return "\n".join(out) + "\n"
