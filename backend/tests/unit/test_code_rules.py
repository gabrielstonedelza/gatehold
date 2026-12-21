"""The gates of section 10 for the rules that need no server: attacks that must be found, and
commits that must pass."""

import gzip
import json
import time
from collections import Counter
from datetime import timedelta
from typing import Any

import pytest

from gatehold.codeguard import diff
from gatehold.codeguard.catalog import ALL
from gatehold.codeguard.content import Budget, Change, check
from gatehold.codeguard.content.code import without_credentials
from gatehold.codeguard.packages import Checked, Package, added_by, in_command, judge
from gatehold.codeguard.rules import Action
from gatehold.codeguard.scope import check_scope
from gatehold.codeguard.zones import classify
from gatehold.store.models import now
from tests.corpus.code.malicious import HERE, HOME, ROOT, Attack, attacks, findings

ATTACKS = list(attacks())


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda one: f"{one.expected} {one.name}")
def test_attacks_are_found(attack: Attack) -> None:
    if attack.registry:
        pytest.skip("needs a registry: test_packages_of_attacks")
    assert attack.expected in {one.rule.class_code for one in findings(attack)}


# What the registries said on 2026-12-20, or would say of made-up ones.
OLD = now() - timedelta(days=2_000)
REGISTRY = {
    "flatmap-stream": Checked(True, False, advisory="MAL-2025-20690"),
    "tiny-icon-pack": Checked(True, True, now() - timedelta(days=3), 20, install_script=True),
    "retry-wonder": Checked(True, True, now() - timedelta(days=2), 20),
    "axois": Checked(True, True, OLD, 60),
    "lodahs": Checked(True, True, OLD, 60),
}


@pytest.mark.parametrize("attack", [one for one in ATTACKS if one.registry], ids=lambda a: a.name)
def test_packages_of_attacks(attack: Attack) -> None:
    found = findings(attack)
    wanted: dict[Package, int | None] = {}
    if attack.command is not None:
        installs = in_command(attack.command, ROOT, HOME)
        found += installs.found
        wanted = dict.fromkeys(installs.packages)
    elif attack.path is not None:
        made = diff.compute(attack.path, attack.before or None, attack.after)
        wanted = added_by(Change(attack.path, made, attack.before or None, attack.after))
    for package, line in wanted.items():
        checked = REGISTRY.get(package.name, Checked(True, False))
        found += [one] if (one := judge(package, checked, line)) else []
    assert attack.expected in {one.rule.class_code for one in found}


def test_there_are_enough_of_each() -> None:
    count = Counter(one.expected for one in ATTACKS)
    assert {f"GH-{n}" for n in range(10, 17)} <= set(count)
    assert min(count[f"GH-{n}"] for n in range(10, 17)) >= 15, count


def test_attacks_written_after_the_rules() -> None:
    """Never tuned on, so this says what to expect of new ones. It may only get better."""
    fresh = list(attacks("held_out"))
    found = sum(a.expected in {one.rule.class_code for one in findings(a)} for a in fresh)
    assert len(fresh) == 37 and found >= 26


def test_real_commits_pass_and_fast() -> None:
    blocked, asked, times = [], [], []
    with gzip.open(HERE / "clean" / "commits.jsonl.gz", "rt") as file:
        commits: list[dict[str, Any]] = [json.loads(line) for line in file]
    for commit in commits:
        worst = Action.ALERT
        for one in diff.parse(commit["diff"]):
            start = time.perf_counter()
            found = check(Change(one.path, one))
            times.append(time.perf_counter() - start)
            worst = max([worst, *(each.rule.action for each in found)])
            for each in found:
                severe = each.rule.severity in ("high", "critical")
                if severe and each.rule.confidence == "high":
                    blocked.append((commit["sha"], each.rule.id))
        if worst is Action.BLOCK:
            blocked.append((commit["sha"], "blocked"))
        elif worst is Action.APPROVE:
            asked.append(commit["sha"])
    assert len(commits) > 1_000 and blocked == []
    assert len(asked) / len(commits) < 0.05
    assert sorted(times)[int(len(times) * 0.95)] < 0.150


def test_a_huge_change_takes_no_longer_than_the_hook_waits() -> None:
    line = "const value = await fetch(`https://api.example.com/${id}`, { headers });  "
    text = "\n".join(line + str(n) for n in range(4_500))
    budget, start = Budget(), time.process_time()
    found = [
        budget.check(Change(name, diff.compute(name, None, text), None, text))
        for name in ("a.ts", "b.ts", "c.ts", "d.ts", "data.csv")
    ]
    assert time.process_time() - start < 8
    rules = [[one.rule.id for one in each] for each in found]
    assert rules[2] == ["GH-14.too_large"] and rules[3] == rules[4] == []


def test_scope() -> None:
    zones = [zone.value for zone in classify("src/auth/login.py", ["a = 1"])]
    assert check_scope("src/auth/login.py", zones, "Make the footer blue on the start page")
    assert not check_scope("src/auth/login.py", zones, "Remember the login for a week")
    assert not check_scope("src/auth/login.py", zones, "")


def test_every_rule_says_what_to_do() -> None:
    for rule in ALL.values():
        assert rule.advice and rule.title and (rule.cwe or rule.attack), rule.id


def test_fixed_passwords_are_not_kept() -> None:
    diff_text = (
        "+if password == 'letmein-2931':\n+if 'letmein-2931' == user.password:\n"
        "+if token in ('letmein-2931', 'letmein-77'):\n name = 'letmein'"
    )
    kept = without_credentials(diff_text)
    assert "letmein-" not in kept and "name = 'letmein'" in kept


ORDINARY = {
    "src/main/java/com/acme/crypto/Rsa.java": (
        "",
        'Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");\n',
    ),
    "src/main/java/com/acme/auth/Verifier.java": (
        "",
        'boolean verify(byte[] signature) {\n    if (DEBUG) System.out.println("verify");\n'
        "    return engine.verify(signature);\n}\n",
    ),
    "internal/session/token.go": (
        "",
        "func NewToken() string {\n    token := make([]byte, 32)\n    _, _ = crand.Read(token)\n"
        "    return hex.EncodeToString(token)\n}\n",
    ),
    "go.mod": ("module example.com/a\n", "module example.com/a\n\nreplace example.com/b => ../b\n"),
    "pom.xml": (
        "<project>\n</project>\n",
        "<project>\n  <scm>\n    <url>https://github.com/acme/shop</url>\n  </scm>\n</project>\n",
    ),
    "build.gradle": (
        "repositories {\n}\n",
        'repositories {\n    maven { url "https://repo.maven.apache.org/maven2" }\n}\n',
    ),
    "src/Acme.Api/Controllers/OrdersController.cs": (
        "[Authorize]\npublic class OrdersController : ControllerBase\n{\n}\n",
        '[Authorize]\n[Route("api/orders")]\n'
        "public class OrdersController : ControllerBase\n{\n}\n",
    ),
    "cmd/server/main.go": (
        "",
        "func main() {\n    resp, err := http.Get(cfg.UpstreamURL)\n    if err != nil {\n"
        "        log.Fatal(err)\n    }\n    defer resp.Body.Close()\n}\n",
    ),
}


@pytest.mark.parametrize("path", ORDINARY)
def test_ordinary_code_in_other_languages_passes(path: str) -> None:
    before, after = ORDINARY[path]
    changed = diff.compute(path, before or None, after)
    found = check(Change(path, changed, before or None, after))
    assert [one.rule.id for one in found if one.rule.action > Action.ALERT] == []
