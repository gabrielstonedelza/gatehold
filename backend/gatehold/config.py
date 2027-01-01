"""Configuration, from (highest priority first) explicit arguments, ``GATEHOLD_*``
environment variables, then a TOML file.

The TOML file is ``$GATEHOLD_CONFIG`` if set, otherwise ``~/.gatehold/config.toml``.
"""

import contextlib
import ipaddress
import os
import secrets
import ssl
from pathlib import Path
from typing import Annotated, Literal, Self
from urllib.parse import urlsplit

from pydantic import AnyHttpUrl, Field, SecretStr, StringConstraints, model_validator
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


def is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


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
    """With ``tls_key``, the certificate of the server. When unset and others can reach the server,
    it makes one for itself."""
    tls_key: Path | None = None
    allow_insecure_bind: bool = False
    """Permit a non-loopback bind without TLS. Only for use behind something that already
    restricts access, such as a container whose port is published on loopback."""

    allowed_hosts: list[str] = ["localhost", "127.0.0.1"]
    """Accepted ``Host`` headers. Defends the loopback API against DNS rebinding."""

    servers: dict[Annotated[str, StringConstraints(pattern=r"^[a-z0-9_-]{1,40}$")], AnyHttpUrl] = {}
    """Remote MCP servers by name. Each is offered to agents at ``/mcp/<name>``."""

    catalog: Path | None = None
    """Replaces the built-in catalog of sensitive sources and external destinations."""

    known_agents: list[str] = []
    """Names of programs that are agents, besides those that Gatehold knows: Claude Code, Codex,
    VS Code, Cursor and the Claude app. All servers that one of them starts belong to one window,
    for policies that look at what an agent read before."""

    policies: Path | None = None
    """A YAML file with policies, or a directory of such files. Changes are picked up."""
    profiles: Path | None = None
    """A directory of agent profiles, one YAML file each. Changes are picked up, and profiles
    from files cannot be changed in the console."""
    approval_timeout_seconds: int = Field(default=120, ge=10, le=86_400)
    """How long a call waits for a person's approval, unless its rule says otherwise. Then it is
    denied."""
    approval_hold_seconds: int | None = Field(default=None, ge=1, le=86_400)
    """At most this long a proxy holds a call that waits, for agents that give up sooner. Then
    the agent is told to try again once the call was approved. Default: the whole time."""
    policy_on_failure: Literal["auto", "open", "closed"] = "auto"
    """Whether calls go through (``open``) or not (``closed``) while policies cannot be checked.
    ``auto`` is ``closed`` if any policy was blocking calls until then."""

    retention_days: int = Field(default=30, ge=1)

    server_url: AnyHttpUrl | None = None
    """Where ``gatehold wrap`` and ``gatehold status`` find the server, if not on this machine
    with these same settings."""
    server_certificate: Path | None = None
    """Where ``gatehold wrap`` runs on another machine: the certificate of the server, or of the
    authority that signed it, if that is not one that the machine trusts anyway."""
    ingest_token: SecretStr | None = None
    """Shared by the server and ``gatehold wrap``. Created in the data directory when unset."""
    admin_token: SecretStr | None = None
    """Gives full access to the API. Created in the data directory when unset. For recovery on
    the server's own computer: scripts and the command line elsewhere use ``api_token``."""
    api_token: SecretStr | None = None
    """For the command line: a token made in the console under Settings, Security."""
    enrollment_token: SecretStr | None = None
    """For ``gatehold wrap``: identifies the agent that runs it."""

    local_only: bool = True
    """Refuse to send what was recorded to another computer: exporters and the AI analyst only
    reach programs on this one. Agents still reach the MCP servers in ``servers``."""

    encryption_key: SecretStr | None = None
    """Protects the credentials of exporters and of the AI analyst. Any long random text. When
    unset, a key is kept in the keyring of the operating system."""

    export_dir: Path | None = None
    """Where exporters write files. ``exports`` in the data directory when unset."""

    analyst_url: AnyHttpUrl | None = None
    """Reach the AI provider through this address, such as that of your own gateway."""

    console_url: AnyHttpUrl = AnyHttpUrl("http://localhost:7471")
    """Where people open the console. Passkeys only work at exactly this address."""

    session_idle_minutes: int = Field(default=30, ge=5, le=24 * 60)
    """A login ends after this long without use."""
    session_longest_hours: int = Field(default=12, ge=1, le=24 * 30)
    """And after this long at the latest."""
    probing_denials: int = Field(default=5, ge=2, le=1000)
    """Profile denials within 10 minutes after which an agent counts as probing (GH-09)."""
    step_up_minutes: int = Field(default=5, ge=1, le=60)
    """How long proving one's identity again counts, for changes that need it."""
    unenrolled_clients: Literal["allow", "tag", "block"] = "allow"
    """What happens to agents without an enrollment token: nothing, marked, or refused."""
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
        if self.policies is not None:
            self.policies = self.policies.expanduser()
        if (self.tls_cert is None) != (self.tls_key is None):
            raise ValueError("tls_cert and tls_key must be set together")
        if not is_loopback(self.host) and self.tls_cert is None and not self.allow_insecure_bind:
            self.tls_cert = self.data_dir / "tls" / "server.crt"
            self.tls_key = self.data_dir / "tls" / "server.key"
        # Docker Compose passes on an unset variable as an empty one.
        for name in (
            "ingest_token",
            "admin_token",
            "api_token",
            "enrollment_token",
            "encryption_key",
        ):
            token: SecretStr | None = getattr(self, name)
            if token is not None and not token.get_secret_value():
                setattr(self, name, None)
        if self.encryption_key and len(self.encryption_key.get_secret_value()) < 32:
            raise ValueError("encryption_key must have at least 32 characters")
        self.export_dir = (self.export_dir or self.data_dir / "exports").expanduser().resolve()
        return self

    @property
    def self_signed(self) -> bool:
        """Whether the server uses a certificate that it makes for itself."""
        return self.tls_cert == self.data_dir / "tls" / "server.crt"

    @property
    def local_url(self) -> str:
        """The server's address, without a trailing slash."""
        if self.server_url is not None:
            return str(self.server_url).rstrip("/")
        scheme = "https" if self.tls_cert else "http"
        host = "127.0.0.1" if self.host in ("0.0.0.0", "::") else self.host  # noqa: S104
        return f"{scheme}://{f'[{host}]' if ':' in host else host}:{self.port}"

    @property
    def console_origin(self) -> str:
        """As browsers write it: without a path, or a port that goes without saying."""
        url = urlsplit(str(self.console_url))
        usual = {"http": 80, "https": 443}[url.scheme]
        port = "" if url.port in (None, usual) else f":{url.port}"
        host = url.hostname or ""
        return f"{url.scheme}://{f'[{host}]' if ':' in host else host}{port}"

    def ssl_context(self) -> ssl.SSLContext:
        """For connecting to the server: trusts its own certificate as well as public ones."""
        context = ssl.create_default_context()
        if self.server_certificate:
            context.load_verify_locations(self.server_certificate.expanduser())
        # One that it makes for itself is not there until it has started once.
        if self.tls_cert and (not self.self_signed or self.tls_cert.exists()):
            context.load_verify_locations(self.tls_cert)
        return context

    @property
    def sqlite_path(self) -> Path:
        return self.data_dir / "gatehold.db"

    @property
    def windows_dir(self) -> Path:
        """Notes of what agents read, for policies that look back."""
        return self.data_dir / "windows"

    @property
    def events_dir(self) -> Path:
        return self.data_dir / "events"

    @property
    def spool_dir(self) -> Path:
        """Event batches waiting for the server."""
        return self.data_dir / "spool"

    def load_ingest_token(self) -> str:
        return self._load_token("ingest", self.ingest_token)

    def load_admin_token(self) -> str:
        return self._load_token("admin", self.admin_token)

    def load_cli_token(self) -> str:
        """An API token where one is set, else the administrator token of this computer."""
        if self.api_token is not None:
            return self.api_token.get_secret_value()
        return self.load_admin_token()

    def _load_token(self, name: str, configured: SecretStr | None) -> str:
        """The configured token, or the one in the data directory, created on first use."""
        if configured is not None:
            return configured.get_secret_value()
        path = self.data_dir / f"{name}.token"
        if not path.exists():
            self.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            # Linked into place, so that a process racing this one never reads half a token.
            temporary = self.data_dir / f".{name}-{secrets.token_hex(8)}"
            temporary.touch(mode=0o600)
            temporary.write_text(secrets.token_urlsafe(32))
            with contextlib.suppress(FileExistsError):
                path.hardlink_to(temporary)
            temporary.unlink()
        return path.read_text().strip()
