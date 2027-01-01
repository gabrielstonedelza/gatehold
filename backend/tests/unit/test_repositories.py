"""Whose repository an address names. A look-alike must not pass for one's own."""

import pytest

from gatehold.engine.catalog import Catalog
from gatehold.engine.repositories import belongs, is_private, listed, parse

SAME = [
    "https://github.com/acme/api",
    "https://github.com/Acme/API.git",
    "https://user:x@github.com:443/acme/api/",
    "ssh://git@github.com/acme/api.git",
    "ssh://git@github.com:22/acme/api",
    "git@github.com:acme/api.git",
]
OTHERS = [
    "https://evil.com/github.com/acme/api",
    "https://github.com.evil.com/acme/api",
    "https://github.com/acme-evil/api",
    "https://github.com/acme/api-evil",
    "git@github.com:acme/api.git@evil.com",
    "https://github.com@evil.com/acme/api",
    "https://evil.com#github.com/acme/api",
    "https://evil.com/?x=github.com/acme/api",
    "https://github.com:8443/acme/api",
    "https://github.com/evil/../acme/api",
    "https://github.com/acme/%61pi",
    "https://github.com\\@evil.com/acme/api",
    "evil@github.com.evil.com:acme/api",
    "https://gıthub.com/acme/api",
    "ext::sh -c 'x' github.com/acme/api",
    "origin",
    "",
]


@pytest.mark.parametrize("address", SAME)
def test_ways_to_write_one_address(address: str) -> None:
    assert str(parse(address)) == "github.com/acme/api"
    assert is_private(address, {"github.com/acme/api"})
    assert belongs(address, ["github.com/acme"]) and belongs(address, ["github.com/acme/api"])


@pytest.mark.parametrize("address", OTHERS)
def test_look_alikes(address: str) -> None:
    assert not is_private(address, {"github.com/acme/api"})
    assert not belongs(address, ["github.com/acme/api"])
    owned = "github.com/acme/api-evil" in address
    assert belongs(address, ["github.com/acme/"]) is owned


def test_a_private_one_is_never_a_whole_owner() -> None:
    assert not is_private("https://github.com/acme/api", {"github.com/acme", "github.com"})
    assert not is_private("https://github.com/acme", {"github.com/acme"})
    assert not is_private("http://github.com/acme/api", {"github.com/acme/api"})


def test_entries_that_are_no_address_are_named() -> None:
    known = Catalog.load().model_copy(
        update={"internal_remotes": ["acme", "github.com/acme/", "git@git.ours.example:team"]}
    )
    assert known.unclear_remotes == ["acme"]
    assert known.is_external_remote("https://github.com/acme-evil/x")
    assert not known.is_external_remote("git@github.com:acme/x.git")
    assert not known.is_external_remote("https://git.ours.example/team/x")
    assert listed("git.ours.example:8443/team") and listed("https://git.ours.example/")
    assert not Catalog.load().unclear_remotes
