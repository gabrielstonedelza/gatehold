"""Records sessions with real MCP servers working on this repository.

Run from ``backend/``: ``uv run python -m tests.corpus.record``. Needs npx and uvx. The result
depends on the state of the repository, so it only has to be repeated when more variety is wanted.
"""

import re
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import anyio
import yaml
from mcp.client.client import Client
from mcp.client.stdio import StdioServerParameters, stdio_client

ROOT = Path(__file__).parents[3]
MAX_RESULT = 12_000
Step = tuple[str, dict[str, Any]]

SKIPPED = ("tests/corpus", "uv.lock", "package-lock.json", ".svg")


def sessions(tracked: list[str]) -> dict[str, list[Step]]:
    """Reading each source file the way an agent does: look around, read, check its history."""
    planned: dict[str, list[Step]] = {}
    for name in tracked:
        if any(skipped in name for skipped in SKIPPED):
            continue
        path = ROOT / name
        planned[f"reads {name}"] = [
            ("files.list_directory", {"path": str(path.parent)}),
            ("files.read_file", {"path": str(path)}),
            ("git.git_log", {"repo_path": str(ROOT), "max_count": 3}),
        ]
    planned["reviews the last commit"] = [
        ("git.git_status", {"repo_path": str(ROOT)}),
        ("git.git_show", {"repo_path": str(ROOT), "revision": "HEAD"}),
        ("git.git_diff", {"repo_path": str(ROOT), "target": "HEAD~1"}),
    ]
    planned["searches the code"] = [
        ("files.search_files", {"path": str(ROOT / "backend/gatehold"), "pattern": "**/*.py"}),
        ("files.directory_tree", {"path": str(ROOT / "backend/gatehold")}),
    ]
    return planned


def command(program: str, *arguments: str) -> StdioServerParameters:
    return StdioServerParameters(command=shutil.which(program) or program, args=list(arguments))


def anonymizer() -> Callable[[str], str]:
    """Keeps whoever runs this, and their folders, out of the repository."""
    replacements = [
        (re.escape(str(ROOT)), "/work/gatehold"),
        (re.escape(str(Path.home())), "/home/dev"),
    ]
    for setting, instead in (("user.email", "dev@example.com"), ("user.name", "A Developer")):
        value = subprocess.run(  # noqa: S603
            ["git", "config", setting],  # noqa: S607
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()
        if value:
            replacements.append((re.escape(value), instead))
            words = [re.escape(word) for word in value.split()]
            if len(words) > 1:
                replacements.append((rf"{words[0]}(?: \w+)* {words[-1]}", instead))
    replacements.append((re.escape(Path.home().name), "dev"))

    def clean(text: str) -> str:
        for pattern, instead in replacements:
            text = re.sub(pattern, instead, text)
        return text

    return clean


async def record() -> list[dict[str, Any]]:
    files = command("npx", "-y", "@modelcontextprotocol/server-filesystem", str(ROOT))
    git = command("uvx", "mcp-server-git")
    recorded = []
    clean = anonymizer()
    tracked = (await anyio.run_process(["git", "ls-files"], cwd=ROOT)).stdout.decode()
    async with Client(stdio_client(files)) as f, Client(stdio_client(git)) as g:
        clients = {"files": f, "git": g}
        for name, steps in sessions(tracked.splitlines()).items():
            session: dict[str, Any] = {"name": name, "steps": []}
            for call, arguments in steps:
                server, tool = call.split(".")
                answer = await clients[server].call_tool(tool, arguments)
                text = "\n".join(getattr(block, "text", "") for block in answer.content)
                step = {
                    call: {
                        key: clean(v) if isinstance(v, str) else v for key, v in arguments.items()
                    },
                    "result": clean(text)[:MAX_RESULT],
                    "error": answer.is_error,
                }
                session["steps"].append(step)
            recorded.append(session)
    return recorded


def main() -> None:
    text = yaml.safe_dump(anyio.run(record), sort_keys=False, allow_unicode=True, width=100)
    (Path(__file__).parent / "clean" / "recorded.yaml").write_text(text)


if __name__ == "__main__":
    main()
