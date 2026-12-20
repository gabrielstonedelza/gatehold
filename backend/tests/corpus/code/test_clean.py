"""The clean corpus of Code Guard. What its rules make of it is tested with the rules."""

import gzip
import json
import re
from collections.abc import Iterator
from pathlib import Path

import yaml

from gatehold.codeguard import diff

CLEAN = Path(__file__).parent / "clean"


def commits() -> Iterator[dict[str, str]]:
    with gzip.open(CLEAN / "commits.jsonl.gz", "rt", encoding="utf-8") as lines:
        yield from (json.loads(line) for line in lines)


def test_every_commit_can_be_read() -> None:
    seen = set()
    for commit in commits():
        files = diff.parse(commit["diff"])
        assert files, commit["sha"]
        # Written out again, it is the same.
        for file in files:
            (again,) = diff.parse("diff --git a/f b/f\n" + diff.render(file.hunks))
            assert again.hunks == file.hunks, commit["sha"]
        assert commit["task"], commit["sha"]
        assert not re.search(r"\w@[\w-]+\.[a-z]{2,}\b", commit["task"]), commit["sha"]
        seen.add(commit["sha"])
    assert len(seen) >= 1_000


def test_every_source_has_its_license() -> None:
    sources = yaml.safe_load((CLEAN / "sources.yaml").read_text())
    assert {source["repo"] for source in sources} == {commit["repo"] for commit in commits()}
    for source in sources:
        assert source["license"] in ("MIT", "BSD-3-Clause", "Apache-2.0")
        text = (CLEAN / "licenses" / f"{source['repo'].replace('/', '_')}.txt").read_text()
        assert len(text) > 500
