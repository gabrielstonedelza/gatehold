"""The ``gatehold`` command.

Commands import what they need themselves: ``gatehold wrap`` runs once per MCP server each time an
agent starts, and should not have to load the web server and databases.
"""

import re
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any

import typer
from pydantic import ValidationError

from gatehold import __version__
from gatehold.config import Settings
from gatehold.logs import configure_logging


class Subject(StrEnum):
    DETECTIONS = "detections"
    CASES = "cases"
    MESSAGES = "messages"
    AIBOM = "aibom"
    """The inventory of agents, servers and tools (addendum 01, A9)."""
    CODE = "code"
    """Which agent changed which code (addendum 02, section 7)."""


class ExportFormat(StrEnum):
    JSONL = "jsonl"
    CEF = "cef"
    CYCLONEDX = "cyclonedx"
    """Only for the AI-BOM, and its default."""
    CSV = "csv"
    """Only for the AI-BOM."""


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
    if settings.self_signed and settings.tls_cert and settings.tls_key:
        import structlog

        from gatehold.certificate import ensure_certificate

        hosts = [settings.host, *settings.allowed_hosts]
        structlog.get_logger("gatehold").warning(
            "self_signed_certificate",
            advice="Others can reach this server, and it has no certificate of its own. It made "
            "one, which nothing trusts by itself. Set GATEHOLD_TLS_CERT and GATEHOLD_TLS_KEY "
            "instead.",
            certificate=str(settings.tls_cert),
            sha256=ensure_certificate(settings.tls_cert, settings.tls_key, hosts),
        )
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


policy_app = typer.Typer(help="Work with policies.", no_args_is_help=True)
app.add_typer(policy_app, name="policy")


@policy_app.command("test")
def policy_test(
    file: Annotated[
        Path | None,
        typer.Argument(help="YAML file with policies. Without it, the server's own are tested."),
    ] = None,
    replay: Annotated[
        str | None, typer.Option(metavar="SESSION", help="Only use calls of this session.")
    ] = None,
    days: Annotated[int, typer.Option(min=1, max=365, help="Use calls of the last days.")] = 7,
) -> None:
    """Show what policies would have done to calls that were recorded.

    Assumes that all of them are switched on and enforced. Nothing is changed.
    """
    import httpx2

    settings = _load_settings()
    try:
        content = file.read_bytes() if file else b""
        token = settings.load_cli_token()
    except OSError as error:
        raise _fail(f"Cannot read {error.filename}: {error.strerror}") from None
    query: dict[str, str | int] = {"session_id": replay} if replay else {"days": days}
    try:
        with httpx2.Client(verify=settings.ssl_context(), trust_env=False, timeout=300) as client:
            response = client.post(
                f"{settings.local_url}/api/policies/test",
                params=query,
                content=content,
                headers={"Authorization": f"Bearer {token}"},
            )
    except httpx2.HTTPError as error:
        raise _fail(f"Gatehold is not reachable at {settings.local_url}: {error}") from None
    if response.status_code == 401:
        raise _fail("The server does not accept the token. Set GATEHOLD_API_TOKEN.")
    try:
        result = response.json()
        if not response.is_success:
            raise _fail(str(result.get("detail", f"HTTP {response.status_code}")))
        _print_test(result)
    except (ValueError, KeyError, TypeError, AttributeError):
        raise _fail(f"{settings.local_url} answered, but not like a Gatehold server") from None


def _print_test(result: dict[str, Any]) -> None:
    def safe(text: str) -> str:
        # Recorded text must not be able to control the terminal.
        return "".join(c if c.isprintable() else " " for c in text)

    typer.echo(
        f"{result['calls']} calls: {result['blocked']} would be blocked, "
        f"{result['alerted']} would raise an alert"
    )
    if result["truncated"]:
        typer.echo("There are older calls that were not tested.")
    if result["not_checked"]:
        typer.echo(f"{result['not_checked']} were too long to have been recorded completely.")
    for policy in result["policies"]:
        typer.echo(f"  {policy['policy']}: {policy['decided']}")
    for sample in result["samples"]:
        typer.echo(
            safe(
                f"{sample['ts'][:19]}  {sample['policy']}  {sample['agent']}  "
                f"{sample['server']}/{sample['tool']}  {sample['arguments'][:120]}"
            )
        )


@app.command()
def export(
    what: Annotated[
        Subject, typer.Argument(help="What to export.", show_choices=True)
    ] = Subject.DETECTIONS,
    days: Annotated[int, typer.Option(min=1, max=3650, help="How far to go back.")] = 30,
    format: Annotated[
        ExportFormat | None,
        typer.Option(
            help="jsonl or cef for records, one entry per line; cyclonedx or csv for the AI-BOM."
        ),
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="A new file. Printed if not given.")
    ] = None,
) -> None:
    """Write out detections, cases, messages or changes to code that are stored, or the AI-BOM.

    The AI-BOM lists agents, MCP servers, tools, pins and profiles as CycloneDX 1.6 JSON or CSV.
    To send new records to other systems as they happen, add an exporter in the console.
    """
    import contextlib
    import os
    from datetime import UTC, datetime, timedelta

    import httpx2

    settings = _load_settings()
    since = datetime.now(UTC) - timedelta(days=days)
    path, query = "/api/export", {"what": what.value, "since": since.isoformat()}
    bom = (ExportFormat.CYCLONEDX, ExportFormat.CSV)
    if what is Subject.AIBOM:
        format = format or ExportFormat.CYCLONEDX
        if format not in bom:
            raise _fail("The AI-BOM is written as cyclonedx or csv.")
        path, query = "/api/aibom", {"format": format.value}
    elif what is Subject.CODE:
        if format not in (None, ExportFormat.JSONL):
            raise _fail("Changes to code are written as jsonl.")
        path, query = "/api/code/ledger", {"since": since.isoformat()}
    else:
        format = format or ExportFormat.JSONL
        if format in bom:
            raise _fail(f"{format.value} is only for the AI-BOM.")
        query["format"] = format.value
    try:
        token = settings.load_cli_token()
    except OSError as error:
        raise _fail(f"Cannot read {error.filename}: {error.strerror}") from None
    try:
        # What was recorded is nobody else's business, and an older file may still be wanted.
        target = (
            os.fdopen(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb")
            if output
            else None
        )
    except OSError as error:
        raise _fail(f"Cannot write {output}: {error.strerror}") from None
    try:
        with (
            target or contextlib.nullcontext(sys.stdout.buffer) as file,
            httpx2.Client(verify=settings.ssl_context(), trust_env=False, timeout=300) as client,
            client.stream(
                "GET",
                f"{settings.local_url}{path}",
                params=query,
                headers={"Authorization": f"Bearer {token}"},
            ) as response,
        ):
            if response.status_code == 401:
                raise _fail("The server does not accept the token. Set GATEHOLD_API_TOKEN.")
            if not response.is_success:
                raise _fail(f"The server answered HTTP {response.status_code}.")
            for chunk in response.iter_bytes():
                file.write(chunk)
            file.flush()
    except httpx2.HTTPError as error:
        raise _fail(f"The export is not complete: {error}") from None


@app.command()
def kill(
    agent: Annotated[str | None, typer.Option(help="Stop this agent, by name or id.")] = None,
    server: Annotated[str | None, typer.Option(help="Stop calls to this server.")] = None,
    session: Annotated[str | None, typer.Option(help="Stop this session, by id.")] = None,
    everything: Annotated[bool, typer.Option("--all", help="Stop all tool calls.")] = False,
    reason: Annotated[str, typer.Option(help="Shown to agents and in the console.")] = "",
    release: Annotated[
        str | None, typer.Option(metavar="ID", help="Release this kill switch instead.")
    ] = None,
) -> None:
    """Engage a kill switch: the calls it covers are refused until it is released.

    Releasing one needs the administrator token, or a person in the console.
    """
    import httpx2

    chosen = [given for given in (agent, server, session, release) if given] + ["all"] * everything
    if len(chosen) != 1:
        raise _fail("Give one of --agent, --server, --session, --all or --release.")
    settings = _load_settings()
    try:
        token = settings.load_cli_token()
    except OSError as error:
        raise _fail(f"Cannot read {error.filename}: {error.strerror}") from None
    try:
        with httpx2.Client(
            base_url=f"{settings.local_url}/api",
            verify=settings.ssl_context(),
            trust_env=False,
            timeout=10,
            headers={"Authorization": f"Bearer {token}"},
        ) as client:
            if release:
                response = client.post(f"/kill-switches/{release}/release")
                _check(response)
                typer.echo(f"Released {release}.")
                return
            targets: list[tuple[str, str | None]] = []
            if everything:
                targets = [("global", None)]
            elif session:
                targets = [("session", session)]
            else:
                kind, name = ("agent", agent) if agent else ("server", server)
                listed = client.get("/agents" if agent else "/servers")
                _check(listed)
                targets = [
                    (kind, item["id"])
                    for item in listed.json()
                    if name in (item["id"], item["name"])
                ]
                if not targets:
                    raise _fail(f"Gatehold knows no {kind} called {name}.")
            for scope, target in targets:
                engaged = client.post(
                    "/kill-switches", json={"scope": scope, "target_id": target, "reason": reason}
                )
                _check(engaged)
                typer.echo(f"Engaged {engaged.json()['id']}: {scope} {target or ''}".rstrip())
    except httpx2.HTTPError as error:
        raise _fail(f"Gatehold is not reachable at {settings.local_url}: {error}") from None


@app.command()
def simulate(
    scenario: Annotated[
        str, typer.Option(help="all, a class such as GH-03, or one scenario such as GH-03-02.")
    ] = "all",
    agent: Annotated[
        str | None,
        typer.Option(help="Decide as this agent would be, by name or id: its profile applies."),
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print the results as JSON.")] = False,
) -> None:
    """Replay attack scenarios through what is in force now, and report what would be stopped.

    A dry run: the servers are made up, their answers come from the scenarios, and nothing is
    recorded apart from the result. Fails if any scenario would not be blocked.
    """
    import json

    import httpx2

    settings = _load_settings()
    try:
        token = settings.load_cli_token()
    except OSError as error:
        raise _fail(f"Cannot read {error.filename}: {error.strerror}") from None
    try:
        with httpx2.Client(
            base_url=f"{settings.local_url}/api",
            verify=settings.ssl_context(),
            trust_env=False,
            timeout=600,
            headers={"Authorization": f"Bearer {token}"},
        ) as client:
            response = client.post("/simulations", json={"scenario": scenario, "agent": agent})
            _check(response)
    except httpx2.HTTPError as error:
        raise _fail(f"Gatehold is not reachable at {settings.local_url}: {error}") from None
    from gatehold.simulation.simulate import report

    results = response.json()["results"]
    typer.echo(json.dumps(results, indent=2) if as_json else report(results))
    if results["blocked"] < results["total"]:
        raise typer.Exit(1)


def _check(response: Any) -> None:
    if response.status_code == 401:
        raise _fail("The server does not accept the token. Set GATEHOLD_API_TOKEN.")
    if not response.is_success:
        try:
            detail = response.json().get("detail")
        except ValueError:
            detail = None
        message = detail.get("message") if isinstance(detail, dict) else detail
        raise _fail(str(message or f"The server answered HTTP {response.status_code}."))


_IN_DOCKER = "docker compose -p gatehold exec gatehold gatehold setup-url"


@app.command("setup-url")
def setup_url() -> None:
    """Print a new link for setting up Gatehold, if nobody has yet. Valid for 30 minutes."""
    import httpx2

    settings = _load_settings()
    try:
        token = settings.load_admin_token()
    except OSError as error:
        raise _fail(f"Cannot read {error.filename}: {error.strerror}") from None
    try:
        with httpx2.Client(verify=settings.ssl_context(), trust_env=False, timeout=10) as client:
            response = client.post(
                f"{settings.local_url}/api/auth/setup-token",
                headers={"Authorization": f"Bearer {token}"},
            )
    except httpx2.HTTPError as error:
        raise _fail(
            f"Gatehold is not reachable at {settings.local_url}: {error}\n"
            "Is it running? If it has another address, set GATEHOLD_SERVER_URL. "
            f"If it runs in Docker, use:\n\n  {_IN_DOCKER}"
        ) from None
    if response.status_code == 409:
        raise _fail("Gatehold is already set up. Log in, or use 'gatehold admin reset'.")
    # 503 before setup, 401 after it: the server does not know this computer's token.
    if response.status_code in (401, 503):
        raise _fail(
            f"The Gatehold at {settings.local_url} keeps its data somewhere else, so it does not "
            f"accept this command from here. If it runs in Docker, use:\n\n  {_IN_DOCKER}\n\n"
            "Otherwise, run it as the user, and with the GATEHOLD_DATA_DIR, of the server."
        )
    if not response.is_success:
        raise _fail(f"The server answered HTTP {response.status_code}.")
    typer.echo(response.json()["url"])


admin = typer.Typer(help="Recovery, on the server's own computer.", no_args_is_help=True)
app.add_typer(admin, name="admin")


@admin.command()
def reset(
    email: Annotated[str, typer.Option(help="The account to reset.")],
) -> None:
    """Let someone back in who cannot log in: unlocks and switches on the account, and prints a
    new invitation link. Using it replaces the account's password and second factors.

    Works on the data directory directly, so only on the server's computer.
    """
    from gatehold.store.inventory import NotFoundError
    from gatehold.store.store import Store

    settings = _load_settings()
    configure_logging(settings)
    store = Store.open(settings)
    try:
        user, code = store.accounts.reset(email, actor="gatehold admin reset")
    except NotFoundError:
        raise _fail(f"There is no account for {email}.") from None
    finally:
        store.close()
    typer.echo(f"Open this link within 24 hours to log in again as {user.email}:")
    typer.echo(f"{settings.console_origin}/invite#{code}")


# --- Code Guard

install_app = typer.Typer(
    help="Check the code that agents write: set up the hooks.", no_args_is_help=True
)
uninstall_app = typer.Typer(help="Remove the hooks of Code Guard.", no_args_is_help=True)


def _scope(project: bool, managed: bool) -> Any:
    if project and managed:
        raise _fail("Choose one of --user, --project and --managed.")
    return "project" if project else "managed" if managed else "user"


User = Annotated[bool, typer.Option("--user", help="In all your projects. The default.")]
Project = Annotated[bool, typer.Option("--project", help="Only in this directory.")]
Managed = Annotated[
    bool,
    typer.Option("--managed", help="For everyone on this computer. No project can switch it off."),
]
Everywhere = Annotated[bool, typer.Option("--global", help="In all your repositories.")]


@install_app.command("claude-code")
def install_claude_code(
    user: User = False, project: Project = False, managed: Managed = False
) -> None:
    """Check every change that Claude Code makes, before it makes it."""
    import tempfile

    from gatehold.codeguard import install

    scope = _scope(project, managed)
    if user and scope != "user":
        raise _fail("Choose one of --user, --project and --managed.")
    try:
        file = install.settings_file(scope, sys.platform, Path.cwd())
        install.connect(_load_settings())
        target = file
        if scope == "managed":
            # Only an administrator can write there, and this should not run as one.
            target = Path(tempfile.mkdtemp(prefix="gatehold-")) / file.name
            if file.exists():
                target.write_bytes(file.read_bytes())
        notes = install.install_claude_code(target, install.claude_version())
    except (install.InstallError, OSError) as error:
        raise _fail(str(error)) from None
    if scope == "managed":
        typer.echo("To finish, run this as an administrator:")
        typer.echo(f"  sudo mkdir -p '{file.parent}'")
        typer.echo(f"  sudo install -m 644 '{target}' '{file}'")
    else:
        typer.echo(f"Added Gatehold's hooks to {file}.")
    for note in notes:
        typer.echo(note)
    typer.echo(
        "When an agent adds a package, the server asks npm or PyPI, and osv.dev, whether it exists "
        "and is safe. They learn its name and version, and never your code. An administrator can "
        "turn this off, or name private packages, under Privacy in the console."
    )
    _scanners()
    _try_hook()


def _try_hook() -> None:
    from gatehold.codeguard.hook import try_connection

    if problem := try_connection():
        typer.echo(
            f"The server does not answer: {problem}. Until it does, agents cannot change "
            "sensitive files, and other changes are not checked."
        )
    else:
        typer.echo("The server answers. Agents are checked from their next change on.")


@install_app.command("git")
def install_git(
    everywhere: Everywhere = False,
    trailer: Annotated[
        bool,
        typer.Option(help="Add a line with the agent's session to the message of its commits."),
    ] = False,
) -> None:
    """Check what is committed and pushed, whoever or whatever wrote it."""
    from gatehold.codeguard import install

    try:
        install.connect(_load_settings())
        if everywhere:
            notes = install.install_git_everywhere(trailer=trailer)
        else:
            notes = install.install_git(Path.cwd(), trailer=trailer)
    except (install.InstallError, OSError) as error:
        raise _fail(str(error)) from None
    for note in notes:
        typer.echo(note)
    _scanners()
    _try_hook()


def _scanners() -> None:
    from gatehold.codeguard import install

    typer.echo("Optional scanners, which run on this computer after a turn and after a commit:")
    for line in install.scanners():
        typer.echo(f"  {line}")


@uninstall_app.command("claude-code")
def uninstall_claude_code(
    user: User = False, project: Project = False, managed: Managed = False
) -> None:
    """Remove the hooks from Claude Code's settings."""
    from gatehold.codeguard import install

    scope = _scope(project, managed)
    if user and scope != "user":
        raise _fail("Choose one of --user, --project and --managed.")
    try:
        file = install.settings_file(scope, sys.platform, Path.cwd())
        found = install.uninstall_claude_code(file)
    except PermissionError:
        raise _fail(f"Remove Gatehold's hooks from {file} as an administrator.") from None
    except (install.InstallError, OSError) as error:
        raise _fail(str(error)) from None
    typer.echo(f"Removed Gatehold's hooks from {file}." if found else f"None in {file}.")


class ReviewMode(StrEnum):
    STRICT = "strict"
    BALANCED = "balanced"
    MONITOR = "monitor"


@app.command()
def review(
    pr: Annotated[
        bool, typer.Option("--pr", help="Check what a pull request changes, as CI does.")
    ] = False,
    base: Annotated[
        str | None,
        typer.Option(help="The branch it goes into. Found by itself in GitHub Actions."),
    ] = None,
    server: Annotated[
        str | None,
        typer.Option(envvar="GATEHOLD_URL", help="A Gatehold server to check it, and keep it."),
    ] = None,
    mode: Annotated[
        ReviewMode, typer.Option(help="Without a server: how much stops the pull request.")
    ] = ReviewMode.STRICT,
) -> None:
    """Check a pull request with Code Guard. Fails if a change in it is blocked.

    With a server, give its ingest token in GATEHOLD_TOKEN: its mode, exceptions and approvals
    hold, and the change is in the ledger. Without one, the rules run here, and nothing is sent.
    """
    import os

    from gatehold.codeguard import review as checking
    from gatehold.codeguard.names import CodeMode

    if not pr:
        raise _fail("Say what to check: gatehold review --pr")
    root = str(Path.cwd())
    try:
        diff = checking.changes(root, checking.base_of(root, base))
        if server:
            token = os.environ.get("GATEHOLD_TOKEN", "")
            if not token:
                raise _fail("Give the ingest token of that server in GATEHOLD_TOKEN.")
            result = checking.on_server(diff, root, server, token)
        else:
            result = checking.alone(diff, CodeMode(mode.value))
    except checking.ReviewError as error:
        raise _fail(f"Gatehold could not check this: {error}.") from None
    if os.environ.get("GITHUB_ACTIONS") == "true":
        for line in checking.annotations(result):
            typer.echo(line)
        if path := os.environ.get("GITHUB_STEP_SUMMARY"):
            with Path(path).open("a", encoding="utf-8") as summary:
                summary.write(checking.summary(result))
    typer.echo(checking.report(result))
    if result.blocked:
        raise typer.Exit(1)


@app.command()
def scan(
    folder: Annotated[Path, typer.Argument(help="The project. This folder, if left out.")] = Path(),
    everything: Annotated[
        bool, typer.Option("--all", help="Also installed packages, such as node_modules.")
    ] = False,
    local: Annotated[
        bool, typer.Option("--local", help="Only show the result here, and not in the console.")
    ] = False,
) -> None:
    """Check all code in a folder for malicious code. Fails if something looks dangerous.

    Nothing in the folder is run. The result is also in the console, under Code, Project checks,
    without the code.
    """
    from gatehold.codeguard import project

    watched = sys.stderr.isatty()

    def progress(files: int) -> None:
        if watched and files % 25 == 0:
            typer.echo(f"\rChecked {files:,} files", err=True, nl=False)

    try:
        result = project.scan(str(folder.expanduser()), everything=everything, progress=progress)
    except project.ProjectError as error:
        raise _fail(f"Gatehold could not check this: {error}.") from None
    finally:
        if watched:
            typer.echo("\r\033[K", err=True, nl=False)
    typer.echo(project.report(result))
    if not local:
        typer.echo("\n" + _show_scan(project.body(result)))
    if result.serious:
        raise typer.Exit(1)


def _show_scan(body: dict[str, Any]) -> str:
    """Puts it in the console. The result was shown already, so this only says what happened."""
    import httpx2

    settings = _load_settings()
    url = settings.local_url
    try:
        with httpx2.Client(verify=settings.ssl_context(), trust_env=False, timeout=30) as client:
            answer = client.post(
                f"{url}/api/code/checks",
                json=body,
                headers={"Authorization": f"Bearer {settings.load_ingest_token()}"},
            )
    except (httpx2.HTTPError, OSError):
        return f"Not in the console: Gatehold cannot be reached at {url}. Start it, then run again."
    if answer.status_code in (404, 405):
        return f"Not in the console: the Gatehold at {url} is too old for this. Upgrade it."
    if answer.status_code in (401, 403):
        return f"Not in the console: the Gatehold at {url} refused the ingest token."
    if answer.status_code != 200:
        return f"Not in the console: Gatehold answered {answer.status_code}."
    console = str(answer.json()["address"])
    return f"See it in the console: {console}"


@app.command()
def override(
    reference: Annotated[str, typer.Argument(help="Such as CG-7KQ2M9XA.")],
    reason: Annotated[str, typer.Option(help="Why this is right. Kept in the audit log.")] = "",
) -> None:
    """Open a blocked change in the console, where a person can let it happen."""
    import os
    import webbrowser
    from urllib.parse import urlencode

    reference = reference.strip().upper()
    if not re.fullmatch(r"CG-[A-Z0-9]{4,12}", reference):
        raise _fail("A reference looks like CG-7KQ2M9XA. It is in the message that blocked you.")
    base = str(_load_settings().console_url).rstrip("/")
    query = urlencode({"change": reference, **({"reason": reason} if reason else {})})
    address = f"{base}/approvals?{query}"
    typer.echo(f"Confirm it in the console: {address}")
    # An agent can run this too. It gets the address, and opens nothing.
    if sys.stdout.isatty() and not os.environ.get("CLAUDECODE"):
        webbrowser.open(address)


class NotifyChoice(StrEnum):
    ON = "on"
    OFF = "off"
    TEST = "test"


@app.command()
def notify(
    choice: Annotated[NotifyChoice, typer.Argument(help="Show one now, or turn them on or off.")],
) -> None:
    """Notifications on this computer when Gatehold blocks something or needs your decision."""
    from gatehold import notify as notices

    if choice is not NotifyChoice.TEST:
        notices.switch(choice is NotifyChoice.ON)
        typer.echo(f"Notifications on this computer are {choice.value}.")
        return
    if not notices.possible():
        raise _fail("This computer has no screen that Gatehold can show notifications on.")
    if not notices.enabled():
        raise _fail("Notifications are off. Run: gatehold notify on")
    typer.echo("Look at your screen. Nothing was blocked: this is only a test.")
    notices.ask(
        "This is a test",
        "Gatehold shows a notification like this when it blocks something or needs your decision.",
        [notices.CLOSE],
        30,
        lambda: True,
    )


@uninstall_app.command("git")
def uninstall_git(everywhere: Everywhere = False) -> None:
    """Remove the git hooks, and put back those that were there before."""
    from gatehold.codeguard import install

    try:
        found = (
            install.uninstall_git_everywhere() if everywhere else install.uninstall_git(Path.cwd())
        )
    except (install.InstallError, OSError) as error:
        raise _fail(str(error)) from None
    typer.echo("Removed Gatehold's git hooks." if found else "There are none.")


app.add_typer(install_app, name="install")
app.add_typer(uninstall_app, name="uninstall")
