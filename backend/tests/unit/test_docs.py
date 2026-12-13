"""The guides have to match the code."""

import re
from pathlib import Path

import pytest

from gatehold.engine.analyze import RISKS
from gatehold.engine.engine import CLASSES
from gatehold.policy.model import parse

ROOT = Path(__file__).parents[3]
DOCS = ROOT / "docs"
PAGES = sorted(DOCS.glob("*.md"))
REFERENCE = (DOCS / "detections.md").read_text()


def _anchors(page: Path) -> set[str]:
    titles = re.findall(r"^#+ (.+)$", page.read_text(), re.MULTILINE)
    return {re.sub(r"[^\w\s-]", "", title.lower()).replace(" ", "-") for title in titles}


def test_every_detection_rule_is_explained() -> None:
    documented = set(re.findall(r"^\| `(GH-\d\d\.\w+)`", REFERENCE, re.MULTILINE))
    assert {rule for rule in documented if rule.startswith("GH-05")} == {
        f"GH-05.{risk}" for risk in RISKS
    }
    code = "".join(
        (ROOT / "backend/gatehold/engine" / name).read_text()
        for name in ("engine.py", "analyze.py")
    )
    whole = set(re.findall(r'"(GH-\d\d\.\w+)"', code))
    partial = set(re.findall(r'(?:found\(|"GH-0[28]",)\s*"([a-z_]+)"', code))
    assert whole <= documented
    assert partial <= {rule.split(".")[1] for rule in documented}
    assert {"same_secret", "loop", "poisoned", "look_alike"} <= partial


def test_references_match_the_mappings() -> None:
    for code, info in CLASSES.items():
        assert f"\n## {code} {info.name}\n" in REFERENCE
        owasp = ", ".join(entry.split(":")[0] for entry in info.owasp)
        assert f"| {code} | {owasp} | {', '.join(info.atlas)}".rstrip() in REFERENCE


def test_example_policies_are_valid() -> None:
    text = (DOCS / "policies.md").read_text()
    examples = re.findall(r"```yaml\n(.*?)```", text, re.DOTALL)
    assert len(examples) >= 4
    for example in examples:
        assert len(parse(example)) == 1


@pytest.mark.parametrize("page", PAGES, ids=lambda page: page.name)
def test_links_lead_somewhere(page: Path) -> None:
    for target in re.findall(r"\]\((?!https?://)([^)\s]+)\)", page.read_text()):
        name, _, anchor = target.partition("#")
        linked = page.parent / name if name else page
        assert linked.is_file(), target
        assert not anchor or anchor in _anchors(linked), target
