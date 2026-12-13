"""The ``gatehold`` command."""

import ssl
from typing import Annotated, Any

import httpx2
import typer
import uvicorn
from pydantic import ValidationError

from gatehold import __version__
from gatehold.api.app import create_app
from gatehold.config import Settings
from gatehold.logs import configure_logging

app = typer.Typer(
    help="See what your AI agents do. Stop what they shouldn't.",
    no_args_is_help=True,
    # Rich tracebacks print local variables, which may hold raw secrets.
    pretty_exceptions_enable=False,
)


def _fail(message: str) -> typer.Exit:
    typer.echo(message, err=True)
    return typer.Exit(1)


def _load_settings(**overrides: Any) -> Settings:
    try:
        return Settings(**{key: value for key, value in overrides.items() if value is not None})
    except ValidationError as error:
        # Built by hand because the default text echoes the offending values.
        problems = "\n".join(
            f"  {'.'.join(map(str, item['loc'])) or 'settings'}: {item['msg']}"
            for item in error.errors()
        )
        raise _fail(f"Invalid configuration:\n{problems}") from None
    except (OSError, ValueError) as error:
        raise _fail(f"Cannot read configuration: {error}") from None


def _print_version(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_print_version, is_eager=True, help="Show the version."),
    ] = False,
) -> None:
    pass


@app.command()
def up(
    host: Annotated[str | None, typer.Option(help="Address to listen on.")] = None,
    port: Annotated[int | None, typer.Option(help="Port to listen on.")] = None,
) -> None:
    """Run the Gatehold server."""
    settings = _load_settings(host=host, port=port)
    configure_logging(settings)
    uvicorn.run(
        create_app(settings),
        host=settings.host,
        port=settings.port,
        ssl_certfile=settings.tls_cert,
        ssl_keyfile=settings.tls_key,
        log_config=None,
        access_log=False,
        server_header=False,
    )


@app.command()
def status(
    url: Annotated[
        str | None, typer.Option(help="Server to check. Defaults to the configured one.")
    ] = None,
) -> None:
    """Show whether the Gatehold server is healthy."""
    settings = _load_settings()
    context = ssl.create_default_context()
    if settings.tls_cert:
        context.load_verify_locations(settings.tls_cert)
    if url is None:
        scheme = "https" if settings.tls_cert else "http"
        host = "127.0.0.1" if settings.host in ("0.0.0.0", "::") else settings.host  # noqa: S104
        url = f"{scheme}://{f'[{host}]' if ':' in host else host}:{settings.port}"
    try:
        # trust_env=False: a proxy from the environment must not see or answer this.
        with httpx2.Client(verify=context, trust_env=False, timeout=5) as client:
            health = client.get(f"{url.rstrip('/')}/api/health").json()
        state, version, components = health["status"], health["version"], health["components"]
    except httpx2.HTTPError as error:
        raise _fail(f"Gatehold is not reachable at {url}: {error}") from None
    except (ValueError, KeyError, TypeError):
        raise _fail(f"{url} answered, but not like a Gatehold server") from None

    typer.echo(f"Gatehold {version} at {url}: {state}")
    for name, component in components.items():
        typer.echo(f"  {name}: {component}")
    if state != "ok":
        raise typer.Exit(1)
