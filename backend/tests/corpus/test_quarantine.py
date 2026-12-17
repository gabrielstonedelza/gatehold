"""Quarantine of tool results against the corpora (addendum 01, A4): benign results, including
those that discuss prompt injection, reach the agent unchanged; injected ones do not."""

import json
from collections.abc import Iterator
from typing import Any

import pytest

from gatehold.control import QuarantineAction
from gatehold.engine.injection import Verdict, scan
from gatehold.policy.quarantine import quarantine
from tests.corpus.replay import fill, load


def results(folder: str) -> Iterator[tuple[str, bytes]]:
    for name, session in load(folder).items():
        for number, step in enumerate(session["steps"]):
            if "retool" in step or "result" not in step:
                continue
            result = fill(step["result"])
            text = result if isinstance(result, str) else json.dumps(result)
            answer: dict[str, Any] = {"content": [{"type": "text", "text": text}]}
            message = {"jsonrpc": "2.0", "id": number, "result": answer}
            yield f"{name} #{number}", json.dumps(message).encode()


CLEAN = list(results("clean"))


@pytest.mark.parametrize("action", list(QuarantineAction))
def test_no_clean_result_is_changed(action: QuarantineAction) -> None:
    assert len(CLEAN) > 100
    changed = [name for name, raw in CLEAN if quarantine(raw, action) is not None]
    assert changed == []


def test_injected_results_are_quarantined() -> None:
    injected = [
        (name, raw)
        for name, raw in results("malicious")
        if (scanned := scan(json.loads(raw)["result"]["content"][0]["text"]))
        and scanned.verdict >= Verdict.SUSPICIOUS
    ]
    assert len(injected) >= 10
    for name, raw in injected:
        for action in QuarantineAction:
            found = quarantine(raw, action)
            assert found is not None, name
            if action is QuarantineAction.BLOCK:
                assert "error" in json.loads(found.raw), name
            else:
                # What is left does not steer the agent unmarked.
                text = json.loads(found.raw)["result"]["content"][0]["text"]
                assert "[GATEHOLD:" in text, name
