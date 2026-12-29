"""Code Guard: diffs and what is kept of them."""

import random
import subprocess
from pathlib import Path

import pytest

from gatehold.codeguard import diff, evidence
from gatehold.codeguard.diff import DiffError, FileDiff

KEY_BODY = [
    f"{i:02d}" + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9"[:62]
    for i in range(20)
]
KEY = "\n".join(["-----BEGIN PRIVATE KEY-----", *KEY_BODY, "-----END PRIVATE KEY-----"])


def applied(before: str, change: FileDiff) -> str:
    """The diff has to say all there is to know to get from one text to the other."""
    lines = diff.split(before)
    out: list[str] = []
    at = 0
    for hunk in change.hunks:
        start = hunk.old_start - 1 if hunk.old_count else hunk.old_start
        out += lines[at:start]
        at = start
        for line in hunk.lines:
            text = line.text + ("\n" if line.ended else "")
            if line.mark != "+":
                assert lines[at] == text
                assert line.old == at + 1
                at += 1
            if line.mark != "-":
                out.append(text)
                assert line.new == len(out)
    return "".join(out + lines[at:])


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("", "a\n"),
        ("a\n", ""),
        ("a", "a\n"),
        ("a\nb\nc\n", "a\nB\nc\n"),
        ("a\n" * 20, "a\n" * 19),
        ("a\nb", "a\nb\nc"),
        ("a\r\nb\r\n", "a\r\nc\r\n"),
        # Python counts each of these as several lines, and git does not.
        ("x\x0cy\u2028z\x85\nlast\n", "x\x0cy\u2028z\x85\nlast one\n"),
    ],
)
def test_a_diff_leads_from_one_text_to_the_other(before: str, after: str) -> None:
    change = diff.compute("f", before, after)
    assert applied(before, change) == after
    (again,) = diff.parse("diff --git a/f b/f\n" + diff.render(change.hunks))
    assert again.hunks == change.hunks


def test_large_and_random_files() -> None:
    chance = random.Random(4)  # noqa: S311 (not for secrets)
    for size in (50, 3_000):
        before = [f"line {chance.randrange(size)}\n" for _ in range(size)]
        after = list(before)
        for _ in range(20):
            after.insert(chance.randrange(len(after)), f"new {chance.randrange(9)}\n")
            del after[chance.randrange(len(after))]
        change = diff.compute("f", "".join(before), "".join(after))
        assert applied("".join(before), change) == "".join(after)
        # Not simply everything replaced.
        assert len(change.added) <= 25


def test_nothing_changed() -> None:
    assert diff.compute("f", "a\n", "a\n").hunks == ()


def test_kinds_of_change() -> None:
    assert diff.compute("f", None, "a").kind == "added"
    assert diff.compute("f", "a", None).kind == "deleted"
    assert diff.compute("f", "a", "b").kind == "modified"
    assert diff.compute("f", "a", "b", old_path="g").kind == "renamed"
    assert diff.compute("f", "a", "\0").binary


def test_edits_apply_as_the_agent_means_them() -> None:
    assert diff.edited("a b a", "b", "c") == "a c a"
    assert diff.edited("a b a", "a", "c") is None  # which one?
    assert diff.edited("a b a", "a", "c", everywhere=True) == "c b c"
    assert diff.edited("a", "x", "y") is None
    assert diff.edited("", "", "new file") == "new file"
    assert diff.edited("a", "", "y") is None


def git(folder: Path, *arguments: str) -> str:
    command = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *arguments]
    return subprocess.run(  # noqa: S603
        command, cwd=folder, check=True, capture_output=True, encoding="utf-8"
    ).stdout


def test_reading_what_git_writes(tmp_path: Path) -> None:
    git(tmp_path, "init", "-q")
    same = "".join(f"{i}\n" for i in range(30))
    (tmp_path / "with space.txt").write_text("one\n")
    (tmp_path / "umlaut ü\t.txt").write_text("one\n")
    (tmp_path / "old.py").write_text(same)
    (tmp_path / "gone.py").write_text("-- a comment\n")
    (tmp_path / "run.sh").write_text("true\n")
    (tmp_path / "empty").write_text("")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-qm", "1")
    (tmp_path / "with space.txt").write_text("two")
    (tmp_path / "umlaut ü\t.txt").write_text("two\n")
    (tmp_path / "old.py").rename(tmp_path / "new.py")
    (tmp_path / "new.py").write_text(same + "++ more\n")
    (tmp_path / "gone.py").unlink()
    (tmp_path / "run.sh").chmod(0o755)
    (tmp_path / "data.bin").write_bytes(b"\0\1")
    (tmp_path / "link").symlink_to("/etc/passwd")
    git(tmp_path, "add", "-A")
    text = git(tmp_path, "diff", "--cached", "-M", "--src-prefix=a/", "--dst-prefix=b/")
    found = {change.path: change for change in diff.parse(text)}
    assert set(found) == {
        "with space.txt", "umlaut ü\t.txt", "new.py", "gone.py", "run.sh", "data.bin", "link",
    }  # fmt: skip
    assert not found["with space.txt"].added[0].ended
    assert (found["new.py"].kind, found["new.py"].old_path) == ("renamed", "old.py")
    # Lines that look like the header of a file are lines all the same.
    assert [line.text for line in found["new.py"].added] == ["++ more"]
    assert [line.text for line in found["gone.py"].removed] == ["-- a comment"]
    assert found["gone.py"].kind == "deleted"
    assert found["run.sh"].mode == "100755"
    assert found["data.bin"].binary and found["data.bin"].kind == "added"
    assert found["link"].mode == "120000"


@pytest.mark.parametrize(
    "text",
    [
        "diff --git a/f b/f\n@@ -1,2 +1 @@\n a\n",
        "diff --git a/f b/f\n@@ -1 +1 @@\n*a\n",
        "diff --git a/f b/f\n@@ nonsense @@\n",
        "diff --git a/f b/f\n@@ -1 +1,2 @@\n-a\n-b\n+c\n",
        "diff --cc f\n",
    ],
)
def test_a_diff_that_cannot_be_read_is_refused(text: str) -> None:
    with pytest.raises(DiffError):
        diff.parse(text)


# --- Evidence


def collected(before: str | None, after: str | None, *, whole: bool = True) -> evidence.Evidence:
    change = diff.compute("f", before, after)
    return evidence.collect(change, before, after) if whole else evidence.collect(change)


def test_secrets_are_removed_and_lines_keep_their_numbers() -> None:
    token = "ghp_" + "a1B2c3D4e5" * 4
    found = collected("x = 1\n", f"x = 1\ntoken = '{token}'\n{KEY}\nafter = 2\n")
    assert token not in found.diff and KEY_BODY[3] not in found.diff
    assert "after = 2" in found.diff
    assert "@@ -1,1 +1,25 @@" in found.diff
    assert {"github_token", "private_key"} <= found.credentials


@pytest.mark.parametrize("whole", [True, False])
def test_part_of_a_key_is_removed_too(whole: bool) -> None:
    """A change in the middle of a key shows neither its first nor its last line."""
    changed = KEY.replace(KEY_BODY[10], KEY_BODY[10][::-1])
    found = collected(f"a\n{KEY}\nb\n", f"a\n{changed}\nb\n", whole=whole)
    for line in (*KEY_BODY, KEY_BODY[10][::-1]):
        assert line not in found.diff


def test_the_hash_is_of_what_changed() -> None:
    first = collected("a\nb\n", "a\nc\n").hunk_hash
    assert collected("x\ny\na\nb\n", "x\ny\na\nc\n").hunk_hash == first
    assert collected("a\nb\n", "a\nd\n").hunk_hash != first
    # Nor does it tell anything about a secret.
    secrets = ["password = 'hunter22'\n", "password = 'hunter23'\n"]
    assert len({collected("", one).hunk_hash for one in secrets}) == 1


def test_only_so_much_is_kept() -> None:
    found = collected("", "".join(f"value_{i} = {i}\n" for i in range(50_000)))
    assert len(found.diff) < evidence.MAX_DIFF + 10_000
    assert found.diff.endswith(evidence.CUT + "\n")
    long = collected("", "x" * 100_000)
    assert len(long.diff) < evidence.MAX_LINE + 200
