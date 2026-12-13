"""The ``gatehold`` command.

Commands import what they need themselves: ``gatehold wrap`` runs once per MCP server each time an
agent starts, and should not have to load the web server and databases.
"""

import sys
from typing import Annotated, Any

import typer
from pydantic import ValidationError

from gatehold import __version__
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
    import uvicorn

    from gatehold.api.app import create_app

    settings = _load_settings(host=host, port=port)
    configure_logging(settings)
    # Recording and detection run beside the proxy. Let waiting requests go first sooner.
    sys.setswitchinterval(0.0005)
    uvicorn.run(
        create_app(settings),
        host=settings.host,
        port=settings.port,
        ssl_certfile=settings.tls_cert,
        ssl_keyfile=settings.tls_key,
        log_config=None,
        access_log=False,
        server_header=False,
        # Agents can hold a stream open indefinitely.
        timeout_graceful_shutdown=5,
    )


@app.command(context_settings={"allow_interspersed_args": False})
def wrap(
    command: Annotated[list[str], typer.Argument(help="The MCP server's command and arguments.")],
    name: Annotated[
        str | None, typer.Option(help="Name for the server. Guessed from the command if not given.")
    ] = None,
) -> None:
    """Run a stdio MCP server through Gatehold."""
    from gatehold.proxy.stdio import wrap as run

    settings = _load_settings()
    configure_logging(settings)
    sys.exit(run(settings, command, name))


@app.command()
def status(
    url: Annotated[
        str | None, typer.Option(help="Server to check. Defaults to the configured one.")
    ] = None,
) -> None:
    """Show whether the Gatehold server is healthy."""
    import httpx2

    settings = _load_settings()
    url = (url or settings.local_url).rstrip("/")
    try:
        # trust_env=False: a proxy from the environment must not see or answer this.
        with httpx2.Client(verify=settings.ssl_context(), trust_env=False, timeout=5) as client:
            health = client.get(f"{url}/api/health").json()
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
