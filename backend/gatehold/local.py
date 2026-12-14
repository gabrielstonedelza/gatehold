"""Keeps what was recorded on this computer, unless its administrator decided otherwise."""

from gatehold.config import is_loopback

LOCKED = (
    "This server keeps everything on this computer, so it sends nothing to another one. "
    "GATEHOLD_LOCAL_ONLY=false changes that."
)


def is_here(host: str) -> bool:
    """Whether this name always means the computer that Gatehold runs on. Names that have to be
    looked up do not count, because the answer can change."""
    # How a container reaches the computer that it runs on.
    return host.lower() == "host.docker.internal" or is_loopback(host.lower().strip("[]"))
