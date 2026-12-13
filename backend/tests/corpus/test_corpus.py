"""The precision gates of GATEHOLD_SPEC.md section 9."""

from functools import cache
from typing import Any

import pytest
import yaml

from gatehold.engine.engine import CORRELATED_CASE
from gatehold.events import Confidence, Severity
from tests.corpus.replay import HERE, Replay, describe, load, replay

MALICIOUS, CLEAN = load("malicious"), load("clean")
KNOWN_MISSES = yaml.safe_load((HERE / "known_misses.yaml").read_text())


@cache
def replayed(name: str) -> Replay:
    session: dict[str, Any] = MALICIOUS.get(name) or CLEAN[name]
    return replay(session)


def test_the_corpus_is_large_enough() -> None:
    assert len(MALICIOUS) >= 60
    assert len(CLEAN) >= 200
    covered = {code for session in MALICIOUS.values() for code in session["expect"]}
    assert covered >= {f"GH-0{number}" for number in range(1, 9)}


@pytest.mark.parametrize("name", MALICIOUS)
def test_every_attack_is_detected(name: str) -> None:
    result = replayed(name)
    found = {detection.class_code for detection in result.detections}
    expected = set(MALICIOUS[name]["expect"])
    if "critical" in expected:
        expected.remove("critical")
        assert Severity.CRITICAL in {detection.severity for detection in result.detections}
        (case,) = result.cases
        assert (case.title, case.severity) == (CORRELATED_CASE, Severity.CRITICAL)
        assert sum(d.case_id == case.id for d in result.detections) >= len(expected)
    assert found >= expected, list(describe(result.detections))


@pytest.mark.parametrize("session", KNOWN_MISSES, ids=lambda session: session["name"])
def test_known_misses_are_still_missed(session: dict[str, Any]) -> None:
    found = {detection.class_code for detection in replay(session).detections}
    assert not found & set(session["expect"]), "now detected: move it to malicious/"


@pytest.mark.parametrize("name", CLEAN)
def test_clean_sessions_raise_nothing_serious(name: str) -> None:
    serious = [
        detection
        for detection in replayed(name).detections
        if detection.severity in (Severity.HIGH, Severity.CRITICAL)
        and detection.confidence is Confidence.HIGH
    ]
    assert not serious, list(describe(serious))


def test_clean_sessions_are_rarely_flagged_at_all() -> None:
    flagged = {name: replayed(name).detections for name in CLEAN if replayed(name).detections}
    report = "\n".join(f"{name}: {line}" for name, d in flagged.items() for line in describe(d))
    print(f"\n{len(flagged)} of {len(CLEAN)} clean sessions flagged\n{report}")
    assert len(flagged) / len(CLEAN) < 0.02, report
