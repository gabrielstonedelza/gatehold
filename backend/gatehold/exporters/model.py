"""Where each kind of exporter sends to."""

import ssl
from typing import Annotated, Any, ClassVar, Literal

from pydantic import (
    AfterValidator,
    AnyHttpUrl,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    model_validator,
)

from gatehold.config import is_loopback


def _one_line(text: str) -> str:
    if not text.isprintable() or not text.isascii():
        raise ValueError("must be plain text on one line")
    return text


def _certificates(text: str) -> str:
    try:
        ssl.create_default_context(cadata=text)
    except (ssl.SSLError, ValueError):
        raise ValueError("must be one or more certificates in PEM format") from None
    return text


Secret = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=4000),
    AfterValidator(_one_line),
]
Certificates = Annotated[str, Field(max_length=100_000), AfterValidator(_certificates)]


class _Config(BaseModel):
    """The fields in ``secret`` are never shown again."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    secret: ClassVar[tuple[str, ...]] = ()

    @property
    def target(self) -> str:
        """Where this sends to, without anything secret."""
        raise NotImplementedError

    @property
    def computer(self) -> str | None:
        """The computer that this sends to. None if it does not leave this one."""
        raise NotImplementedError

    def shown(self) -> dict[str, Any]:
        return self.model_dump(mode="json", exclude=set(self.secret))

    def secrets_set(self) -> list[str]:
        return [name for name in self.secret if getattr(self, name) is not None]


class _Http(_Config):
    url: AnyHttpUrl
    ca_certificates: Certificates | None = None
    """Trusted for this exporter, besides those that the computer trusts."""
    insecure: bool = False
    """Accept any certificate, or none at all."""

    @model_validator(mode="after")
    def _check(self) -> "_Http":
        if self.url.scheme == "http" and not self.insecure and not is_loopback(self.computer):
            raise ValueError(
                "the address must start with https://, unless unprotected connections are allowed"
            )
        if self.url.username or self.url.password:
            raise ValueError("the address must not contain a name or password")
        return self

    @property
    def computer(self) -> str:
        return (self.url.host or "").strip("[]")

    @property
    def target(self) -> str:
        return f"{self.url.scheme}://{self.url.host}:{self.url.port}"


class WebhookConfig(_Http):
    type: Literal["webhook"] = "webhook"
    authorization: Secret | None = None
    """Sent as the header ``Authorization``."""
    signing_secret: Secret | None = None
    """Lets the receiver check that a request comes from here."""

    # Many services put the credential in the address itself.
    secret: ClassVar[tuple[str, ...]] = ("url", "authorization", "signing_secret")


class HecConfig(_Http):
    type: Literal["hec"] = "hec"
    token: Secret
    index: Annotated[str, StringConstraints(pattern=r"^[a-z0-9_][a-z0-9_-]{0,79}$")] | None = None
    """The default one of the token, if not given."""

    secret: ClassVar[tuple[str, ...]] = ("token",)


class CefConfig(_Config):
    type: Literal["cef"] = "cef"
    host: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._:-]{1,253}$")]
    port: Annotated[int, Field(ge=1, le=65535)] = 514
    protocol: Literal["udp", "tcp", "tls"] = "tcp"
    ca_certificates: Certificates | None = None
    insecure: bool = False
    """With ``tls``, accept any certificate."""

    @property
    def computer(self) -> str:
        return self.host

    @property
    def target(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.protocol}://{host}:{self.port}"


class JsonlConfig(_Config):
    type: Literal["jsonl"] = "jsonl"
    computer: ClassVar[None] = None
    # Only a name, so that this cannot write to other places on the computer.
    file: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}\.jsonl$")]

    @property
    def target(self) -> str:
        return self.file


ExporterConfig = Annotated[
    WebhookConfig | HecConfig | CefConfig | JsonlConfig, Field(discriminator="type")
]
config_adapter: TypeAdapter[WebhookConfig | HecConfig | CefConfig | JsonlConfig] = TypeAdapter(
    ExporterConfig
)
