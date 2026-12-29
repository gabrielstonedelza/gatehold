"""Collects the clean corpus for Code Guard from local clones of open-source repositories.

    git clone --bare --single-branch --no-tags --depth 130 https://github.com/pallets/flask.git \\
        clones/pallets_flask
    uv run python -m tests.corpus.code.collect clones

Only for repositories under a license that permits use with its text kept, which goes into
``licenses/``. Names and addresses of people are removed from commit messages.
"""

import gzip
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml

from gatehold.codeguard import diff, evidence
from gatehold.codeguard.diff import DiffError

HERE = Path(__file__).parent / "clean"
PER_REPO = 48
BOTS_PER_REPO = 8
MAX_FILES = 25
MAX_DIFF = 60_000
START = "\x01commit\x01"
END = "\x01diff\x01"
_PEOPLE = re.compile(
    r"^(?:signed-off-by|co-authored-by|reviewed-by|acked-by|reported-by|tested-by|cc|pr-url"
    r"|reviewed-on|approved-by)\b.*$",
    re.IGNORECASE | re.MULTILINE,
)
_ADDRESS = re.compile(r"<?[\w.+-]+@(?:[\w-]+\.)+[A-Za-z]{2,}>?")
_LICENSES = {
    "Apache-2.0": "Apache License",
    "MIT": "Permission is hereby granted, free of charge",
    "BSD-3-Clause": "Redistribution and use in source and binary forms",
}


def git(repo: Path, *arguments: str) -> str:
    done = subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), *arguments],  # noqa: S607
        check=True,
        capture_output=True,
    )
    return done.stdout.decode("utf-8", "replace")


def license_of(repo: Path) -> tuple[str, str]:
    """Its kind and its text. Fails if it is none of those that are known to be fine."""
    names = git(repo, "ls-tree", "--name-only", "HEAD").split("\n")
    text = "\n\n".join(
        git(repo, "show", f"HEAD:{name}")
        for name in names
        if re.match(r"(?:licen[sc]e|notice)", name, re.IGNORECASE)
    )
    for kind, sign in _LICENSES.items():
        if sign in re.sub(r"\s+", " ", text):
            return kind, text
    raise SystemExit(f"{repo.name}: unknown license")


def commits(repo: Path) -> tuple[list[dict[str, str]], dict[str, int]]:
    log = git(
        repo, "log", "--no-merges", "-n", "200", "-p", "-M", "--no-color", "--no-ext-diff",
        "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/",
        f"--format={START}%H%x00%P%x00%an%x00%B{END}",
    )  # fmt: skip
    found: list[dict[str, str]] = []
    left_out = {"size": 0, "credentials": 0}
    bots = 0
    for entry in log.split(START)[1:]:
        head, _, text = entry.partition(END)
        sha, parents, author, message = head.split("\0", 3)
        text = text.strip("\n") + "\n"
        if not parents or not text.strip():  # where the clone ends, everything looks new
            continue
        is_bot = "[bot]" in author
        if is_bot and bots >= BOTS_PER_REPO:
            continue
        try:
            files = diff.parse(text)
        except DiffError:
            raise SystemExit(f"{repo.name} {sha}: cannot be read") from None
        if len(files) > MAX_FILES or len(text) > MAX_DIFF:
            left_out["size"] += 1
            continue
        if any(evidence.collect(file).credentials for file in files):
            left_out["credentials"] += 1
            continue
        bots += is_bot
        subject, _, body = message.partition("\n")
        task = _ADDRESS.sub("", f"{subject}\n{_PEOPLE.sub('', body)}").strip()
        if not task:  # a commit without a message
            continue
        found.append({"sha": sha, "task": task, "diff": text})
        if len(found) == PER_REPO:
            break
    return found, left_out


def main(clones: Path) -> None:
    (HERE / "licenses").mkdir(parents=True, exist_ok=True)
    sources: list[dict[str, Any]] = []
    total = 0
    # Without a time, so that the same commits give the same file.
    with (HERE / "commits.jsonl.gz").open("wb") as raw, gzip.GzipFile("", "wb", 9, raw, 0) as out:
        for repo in sorted(path for path in clones.iterdir() if path.is_dir()):
            url = git(repo, "config", "remote.origin.url").strip().removesuffix(".git")
            name = url.removeprefix("https://github.com/")
            kind, text = license_of(repo)
            found, left_out = commits(repo)
            (HERE / "licenses" / f"{repo.name}.txt").write_text(text)
            for one in found:
                out.write(json.dumps({"repo": name, **one}, ensure_ascii=False).encode() + b"\n")
            total += len(found)
            sources.append(
                {
                    "repo": name,
                    "url": url,
                    "license": kind,
                    "head": git(repo, "rev-parse", "HEAD").strip(),
                    "commits": len(found),
                    "left_out": left_out,
                }
            )
    (HERE / "sources.yaml").write_text(yaml.safe_dump(sources, sort_keys=False))
    print(f"{total} commits from {len(sources)} repositories")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
