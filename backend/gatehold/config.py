"""Configuration, from (highest priority first) explicit arguments, ``GATEHOLD_*``
environment variables, then a TOML file.

The TOML file is ``$GATEHOLD_CONFIG`` if set, otherwise ``~/.gatehold/config.toml``.
"""

import ipaddress
import os
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, model_validator
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    TomlConfigSettingsSource,
)

DEFAULT_HOME = Path("~/.gatehold")


def config_path() -> Path:
    explicit = os.environ.get("GATEHOLD_CONFIG")
    if not explicit:
        return (DEFAULT_HOME / "config.toml").expanduser()
    path = Path(explicit).expanduser()
    if not path.is_file():
        # Falling back to defaults here could silently drop security settings.
        raise FileNotFoundError(f"GATEHOLD_CONFIG points to a missing file: {path}")
    return path


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="GATEHOLD_", extra="forbid")

    data_dir: Path = DEFAULT_HOME / "data"
    host: str = "127.0.0.1"
    port: int = Field(default=7470, ge=1, le=65535)

    tls_cert: Path | None = None
    tls_key: Path | None = None
    allow_insecure_bind: bool = False
    """Permit a non-loopback bind without TLS. Only for use behind something that already
    restricts access, such as a container whose port is published on loopback."""

    allowed_hosts: list[str] = ["localhost", "127.0.0.1"]
    """Accepted ``Host`` headers. Defends the loopback API against DNS rebinding."""

    log_level: Literal["debug", "info", "warning", "error"] = "info"
    log_format: Literal["console", "json"] = "console"

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (
            init_settings,
            env_settings,
            TomlConfigSettingsSource(settings_cls, toml_file=config_path()),
        )

    @model_validator(mode="after")
    def _check(self) -> Self:
        self.data_dir = self.data_dir.expanduser().resolve()
        if (self.tls_cert is None) != (self.tls_key is None):
            raise ValueError("tls_cert and tls_key must be set together")
        if not is_loopback(self.host) and self.tls_cert is None and not self.allow_insecure_bind:
            raise ValueError(
                f"refusing to listen on {self.host} without TLS: set tls_cert and tls_key, "
                "or allow_insecure_bind if access is restricted some other way"
            )
        return self

    @property
    def sqlite_path(self) -> Path:
        return self.data_dir / "gatehold.db"

    @property
    def events_dir(self) -> Path:
        return self.data_dir / "events"
