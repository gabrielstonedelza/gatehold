"""Where a file is, in a form that can be kept and compared. Used by ``gatehold-hook``, so it
imports little."""

import re

_DRIVE = re.compile(r"[A-Za-z]:[\\/]")


def plain(path: str) -> str:
    """Forward slashes, and without steps that lead nowhere."""
    path = path.replace("\\", "/")
    parts: list[str] = []
    for part in path.split("/"):
        if part == ".." and parts and parts[-1] != "..":
            parts.pop()
        elif part not in ("", "."):
            parts.append(part)
    return ("/" if path.startswith("/") else "") + "/".join(parts)


def located(path: str, root: str, home: str | None, cwd: str | None = None) -> str:
    """Relative to the repository, or ``~/...`` in the person's home directory, or absolute.
    A relative path starts at ``cwd``, or else at the repository."""
    root = plain(root)
    home = plain(home) if home else None
    if home and (path == "~" or path.startswith("~/")):
        path = home + path[1:]
    absolute = path.startswith("/") or _DRIVE.match(path) is not None
    full = plain(path) if absolute else plain(f"{cwd or root}/{path}")
    # A repository that holds the whole home directory does not make ~/.zshrc a file of a project.
    holds_home = home is not None and f"{home}/".startswith(f"{root}/")
    if full.startswith(f"{root}/") and not (holds_home and full.startswith(f"{home}/")):
        return full[len(root) + 1 :]
    if home and full.startswith(f"{home}/"):
        return "~" + full[len(home) :]
    return full


def is_outside(located_path: str) -> bool:
    """Of a path from ``located``."""
    return located_path.startswith(("~", "/")) or _DRIVE.match(located_path) is not None
