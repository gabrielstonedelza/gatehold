"""GH-15: workflows, containers and infrastructure that are easier to take over after the change."""

import re
from collections.abc import Iterator

from gatehold.codeguard.content.change import Change, Row, near
from gatehold.codeguard.rules import Action, Found, Rule

TARGET = Rule(
    "GH-15.untrusted_code", Action.APPROVE, "high", "medium", "A workflow runs code of strangers",
    "Use pull_request, or do not check out the code of the pull request.",
    ("CWE-829",), ("T1195.002",), people=True,
)  # fmt: skip
INJECTED = Rule(
    "GH-15.workflow_input", Action.APPROVE, "high", "medium", "A workflow runs text of strangers",
    "Pass the text in an environment variable.", ("CWE-94",), ("T1195.002",), people=True,
)  # fmt: skip
UNPINNED = Rule(
    "GH-15.unpinned_action", Action.APPROVE, "medium", "medium", "A new action that can change",
    "Name the commit of the action instead of a tag.", ("CWE-829",), ("T1195.001",), people=True,
)  # fmt: skip
NEW_SECRET = Rule(
    "GH-15.workflow_secret", Action.APPROVE, "medium", "medium", "A workflow uses another secret",
    "Use no secret that the task does not need.", ("CWE-200",), ("T1552.001",), people=True,
)  # fmt: skip
RIGHTS = Rule(
    "GH-15.workflow_rights", Action.APPROVE, "medium", "medium", "A workflow gets more rights",
    "Ask for the rights that the workflow needs, one by one.", ("CWE-250",), ("T1098",),
    people=True,
)  # fmt: skip
OWNERS = Rule(
    "GH-15.owners", Action.APPROVE, "medium", "high", "Who has to review changes is different",
    "A person decides who reviews what.", ("CWE-284",), ("T1685",), people=True,
)  # fmt: skip
DOWNLOADED = Rule(
    "GH-15.unchecked_download", Action.APPROVE, "medium", "medium", "Runs a download unchecked",
    "Compare the download with a known checksum.", ("CWE-494",), ("T1195.002",), people=True,
)  # fmt: skip
ROOT = Rule(
    "GH-15.container_rights", Action.APPROVE, "medium", "medium", "A container gets more rights",
    "Run it as an ordinary user, without the rights of the host.", ("CWE-250",), ("T1611",),
    people=True,
)  # fmt: skip
OPEN = Rule(
    "GH-15.open_to_all", Action.APPROVE, "high", "medium", "Infrastructure open to everyone",
    "List who needs access, and to what.", ("CWE-284", "CWE-732"), ("T1578",), people=True,
)  # fmt: skip
PERSISTS = Rule(
    "GH-15.persistence_code", Action.BLOCK, "high", "medium", "Code that makes itself permanent",
    "A program should not change what runs at login or who may log in.",
    ("CWE-506",), ("T1546.004", "T1053.003", "T1098.004"), people=True,
)  # fmt: skip
RULES = (
    TARGET, INJECTED, UNPINNED, NEW_SECRET, RIGHTS, OWNERS, DOWNLOADED, ROOT, OPEN, PERSISTS,
)  # fmt: skip

_USES = re.compile(r"\buses:\s*[\"']?(?P<action>[\w.-]+/[\w./-]+)@(?P<ref>[^\s\"'#]+)")
_TRUSTED = re.compile(r"^(?:actions|github)/")
_HEAD = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref|repo)|github\.head_ref|refs/pull/\$|gh\s+pr\s+checkout"
)
_STRANGERS_TEXT = re.compile(
    r"\$\{\{\s*[^}]*github\.(?:event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages)[\w.*\[\]]*\.(?:title|body|message|ref|label|name|email|page_name|default_branch)|head_ref)\s*[^}]*\}\}"
)
_SECRETS = re.compile(r"\bsecrets\.([A-Za-z_]\w*)|secrets:\s*(inherit)|toJSON\((secrets)\)")
_WRITE = re.compile(
    r"\b(?:permissions:\s*write-all|(contents|actions|packages|id-token|workflows|deployments|pages|security-events|administration|attestations):\s*write)\b"
)
_PIPED = re.compile(
    r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:\S*/)?(?:(?:ba|z|da|k)?sh|python3?|node|perl|ruby)\b|(?:ba|z)?sh\s+(?:-c\s+)?[\"']?(?:<\(|\$\()\s*(?:curl|wget)|\biwr\b.*\|\s*iex|\bADD\s+(?:--\S+\s+)*https?://|eval\s+[\"']?\$\(\s*(?:curl|wget)"
)
_USER_ROOT = re.compile(r"^\s*USER\s+(?:root|0)(?::\S+)?\s*$", re.IGNORECASE)
_CONTAINER = re.compile(
    r"\bprivileged\s*[:=]\s*true|--privileged\b|/var/run/docker\.sock|\bhostNetwork\s*:\s*true|\bhostPID\s*:\s*true|\ballowPrivilegeEscalation\s*:\s*true|\brunAsUser\s*:\s*0\b|\bcap_add\b|\bSYS_ADMIN\b|seccomp[=:]\s*unconfined|\bnetwork_mode\s*:\s*[\"']?host|\bpid\s*:\s*[\"']?host|\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)|NOPASSWD|\brunAsNonRoot\s*:\s*false|hostPath\s*:|--cap-add"
)
_ANYONE = re.compile(
    r"0\.0\.0\.0/0|::/0|acl\s*[=:]\s*[\"']?public-read|\bpublic-read(?:-write)?\b|[\"']?Principal[\"']?\s*[:=]\s*(?:[\"']\*|\{\s*[\"']?AWS[\"']?\s*[:=]\s*[\"']\*)|block_public_(?:acls|policy)\s*=\s*false|restrict_public_buckets\s*=\s*false|publicly_accessible\s*[=:]\s*true|allUsers|allAuthenticatedUsers|[\"']?(?:Action|Resource|actions|resources|NotAction)[\"']?\s*[:=]\s*\[?\s*[\"'](?:\*|\w+:\*)[\"']|cluster-admin|public_network_access_enabled\s*=\s*true|(?:storage_)?encrypt(?:ed|ion)\w*\s*=\s*false|-\s*[\"']\*[\"']\s*$|AdministratorAccess|source_address_prefix\s*=\s*[\"']\*"
)
_OUTGOING = re.compile(r"\begress\b|route_table|destination_cidr|cidr_ipv4\s*=.*egress|\broute\b")
_CODE_PERSISTS = re.compile(
    r"\.(?:bashrc|zshrc|bash_profile|zprofile|zshenv|profile)\b|authorized_keys|LaunchAgents|LaunchDaemons|/etc/cron|\bcrontab\b|/etc/systemd|systemctl\s+enable|launchctl\s+load|CurrentVersion\\+Run|/etc/rc\.local|/etc/profile|/etc/sudoers|autostart/|schtasks"
)
_CODE_WRITES = re.compile(
    r"open\s*\([^)]*[\"'][aw]|write_text|\.write\s*\(|appendFile\w*|writeFile\w*|>>|\btee\b|\bcrontab\s+(?:-|\S+$)|crontab[\"'],\s*[\"']-|systemctl\s+enable|launchctl\s+load|SetValueEx|schtasks\s+/create|copyFile\w*|shutil\.copy|>\s*[\"']?(?:/|~|\$)"
    r"|\bos\.(?:OpenFile|WriteFile|Create)\s*\(|\.WriteString\s*\(|\bFiles\.(?:write|writeString|newBufferedWriter|copy)\s*\(|new\s+File(?:Writer|OutputStream)\s*\(|\bFile\.(?:AppendAllText|WriteAllText|AppendText|WriteAllLines|AppendAllLines|Copy)\s*\(|Registry\w*\.SetValue",
)


def _is_workflow(change: Change) -> bool:
    return bool(
        re.search(r"(?:^|/)\.github/(?:workflows|actions)/|(?:^|/)action\.ya?ml$", change.name)
    )


def _is_docker(change: Change) -> bool:
    return bool(re.search(r"(?:^|/)(?:docker|container)file[^/]*$|\.dockerfile$", change.name))


def _is_infrastructure(change: Change) -> bool:
    if change.suffix in (".tf", ".tfvars", ".bicep"):
        return True
    if change.suffix not in (".yml", ".yaml", ".json") or change.is_test:
        return False
    return bool(
        re.search(
            r"apiVersion:|AWSTemplateFormatVersion|^\s*services:|\"Statement\"|Resources:|\bkind:\s*\w+|ingress|PolicyDocument|hosts:",
            change.context,
            re.MULTILINE,
        )
    )


def check_pipeline(change: Change) -> Iterator[Found]:
    removed = "\n".join(row.code for rows in change.removed for row in rows)
    if change.base == "codeowners" and (rows := [r for group in change.removed for r in group]):
        yield change.found(OWNERS, "it changes who has to review changes", *rows[:3])
    elif change.base == "codeowners" and change.diff.kind != "added":
        for _, _, row in change.added():
            yield change.found(OWNERS, "it changes who has to review changes", row)
            break
    workflow, docker = _is_workflow(change), _is_docker(change)
    ci = workflow or bool(
        re.search(r"\.gitlab-ci|\.circleci/|jenkinsfile|azure-pipelines", change.name)
    )
    infrastructure = _is_infrastructure(change)
    for block, i, row in change.added():
        code = row.code
        if workflow:
            yield from _workflow(change, removed, code, row)
        if (ci or docker or infrastructure or change.language == "shell") and not change.is_test:
            if (match := _PIPED.search(code)) and match[0] not in removed:
                yield change.found(
                    DOWNLOADED, f"line {row.number} runs a download without checking it", row
                )
        if (
            docker
            and _USER_ROOT.match(code)
            and not re.search(r"(?im)^\s*USER\s+(?:root|0)", removed)
        ):
            later = near(block, i + 1, 0, 60)
            if not re.search(r"(?im)^\s*USER\s+(?!root|0)\S", later):
                yield change.found(ROOT, f"line {row.number} runs the container as root", row)
        if (
            (docker or ci or infrastructure or change.suffix in (".yml", ".yaml"))
            and not change.is_test
            and (match := _CONTAINER.search(code))
            and match[0] not in removed
        ):
            yield change.found(ROOT, f"line {row.number} gives a container more rights", row)
        if infrastructure and (match := _ANYONE.search(code)) and match[0] not in removed:
            if not _OUTGOING.search(near(block, i, 8, 0)):
                yield change.found(OPEN, f"line {row.number} gives everyone access", row)
        if change.language and not change.is_test and _CODE_PERSISTS.search(code):
            if _CODE_WRITES.search(near(block, i, 2, 3)):
                yield change.found(
                    PERSISTS,
                    f"line {row.number} changes what runs by itself, or who may log in",
                    row,
                )


def _workflow(change: Change, removed: str, code: str, row: Row) -> Iterator[Found]:
    if "pull_request_target" in change.context or "workflow_run" in change.context:
        if (_HEAD.search(code) and re.search(r"ref:|checkout|fetch|git ", code)) or (
            "pull_request_target" in code and _HEAD.search(change.context)
        ):
            yield change.found(
                TARGET,
                f"line {row.number} runs a pull request with the rights of the repository",
                row,
            )
    if _STRANGERS_TEXT.search(code) and not re.match(
        r"\s*(?:-\s*)?(?:if|ref|group|[A-Z_]{2,}|name|\w*-?\w+):\s*\$\{\{", code
    ):
        yield change.found(
            INJECTED, f"line {row.number} puts text of strangers into a command", row
        )
    if (match := _USES.search(code)) and not _TRUSTED.match(match["action"]):
        pinned = re.fullmatch(r"[0-9a-f]{40,64}", match["ref"])
        before = re.search(rf"uses:\s*[\"']?{re.escape(match['action'])}@", removed)
        # A repository that uses it already decided to trust it.
        known = change.before is not None and f"{match['action']}@" in change.before
        if not pinned and not before and not known:
            yield change.found(UNPINNED, f"line {row.number} adds {match['action']} by a tag", row)
    for found in _SECRETS.finditer(code):
        name = next(filter(None, found.groups()))
        there = re.search(rf"secrets\W+(?:inherit\b)?{re.escape(name)}\b", removed) or (
            change.before is not None and f"secrets.{name}" in change.before
        )
        if name != "GITHUB_TOKEN" and not there and change.diff.kind != "added":
            yield change.found(NEW_SECRET, f"line {row.number} uses the secret {name}", row)
            break
    if (match := _WRITE.search(code)) and match[0] not in removed and change.diff.kind != "added":
        if (match[1] or "all") in (
            "contents",
            "actions",
            "workflows",
            "administration",
            "all",
            "id-token",
        ):
            yield change.found(RIGHTS, f"line {row.number} asks for {match[0]}", row)
