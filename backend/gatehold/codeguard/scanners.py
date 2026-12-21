"""GH-18: what Semgrep, OSV-Scanner and Gitleaks say, as findings (addendum 02, section 4.4)."""

from gatehold.codeguard.content.change import is_for_show
from gatehold.codeguard.content.code import SECRET, TEST_SECRET
from gatehold.codeguard.names import FindingSource
from gatehold.codeguard.packages import MALICIOUS
from gatehold.codeguard.report import EngineFinding
from gatehold.codeguard.rules import Action, Found, Rule

WEAK_CODE = Rule(
    "GH-18.code", Action.ALERT, "medium", "medium", "Code with a known weakness",
    "Change it as the explanation says, or have a person confirm that nobody can make use of it.",
    ("CWE-710",),
)  # fmt: skip
VULNERABLE = Rule(
    "GH-18.vulnerable_package", Action.ALERT, "medium", "medium",
    "A package with known vulnerabilities",
    "Use a version without them. osv.dev says for each which versions have it.",
    ("CWE-1395",), ("T1195.001",), people=True,
)  # fmt: skip
RULES = (WEAK_CODE, VULNERABLE)

SOURCES = {
    "semgrep": FindingSource.SEMGREP,
    "osv-scanner": FindingSource.OSV,
    "gitleaks": FindingSource.GITLEAKS,
}
MOST_IDS = 3


def leaked(path: str, line: int | None, kind: str, text: str | None = None) -> Found:
    """``text`` is the line, if it is known."""
    where = f"line {line} of {path}" if line else path
    return Found(
        TEST_SECRET if is_for_show(path) else SECRET,
        f"{where} has what Gitleaks takes for a credential ({kind.replace('-', ' ')})",
        path,
        line,
        (text,) if text else (),
        source=FindingSource.GITLEAKS,
    )


def normalized(one: EngineFinding, path: str) -> Found:
    """``path`` is as from ``paths.located``."""
    if one.engine == "gitleaks":
        return leaked(path, one.line_start, one.rule)
    if one.engine == "osv-scanner":
        package = f"{one.package} {one.version}".strip()
        ids = ", ".join(one.ids[:MOST_IDS])
        if len(one.ids) > MOST_IDS:
            ids += f" and {len(one.ids) - MOST_IDS} more"
        malicious = one.rule == "malicious"
        what = "is known to be malicious" if malicious else "has known vulnerabilities"
        return Found(
            MALICIOUS if malicious else VULNERABLE._replace(severity=one.severity),
            f"{package} in {path} {what} ({ids})",
            one.package or path,
            one.line_start,
            source=FindingSource.OSV,
            item=one.package or None,
        )
    where = f"line {one.line_start} of {path}" if one.line_start else path
    return Found(
        WEAK_CODE._replace(
            severity=one.severity,
            confidence=one.confidence,
            cwe=tuple(one.cwe) or WEAK_CODE.cwe,
        ),
        f"{where}: {one.message.rstrip('.') or one.rule}",
        path,
        one.line_start,
        source=FindingSource.SEMGREP,
        item=one.rule,
        last=one.line_end,
    )
