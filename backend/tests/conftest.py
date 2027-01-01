import os
from pathlib import Path

import pytest
from pydantic import SecretStr

from gatehold.config import Settings


@pytest.fixture(autouse=True)
def isolated_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the developer's own Gatehold configuration, keyring and data out of the tests."""
    for name in list(os.environ):
        if name.startswith("GATEHOLD_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "keyring.backends.fail.Keyring")
    monkeypatch.setenv("GATEHOLD_NOTIFY", "off")  # nothing on the developer's screen
    monkeypatch.setenv("HOME", str(tmp_path / "home"))


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        data_dir=tmp_path / "data",
        allowed_hosts=["testserver"],
        # The keyring is switched off in tests. Some need none: they set this to None.
        encryption_key=SecretStr("only-for-these-tests-" * 2),
    )
