# Command line

Install the command with `uv tool install ./backend` or `pipx install ./backend`.

## gatehold wrap

Runs a local MCP server behind Gatehold. Everything after `wrap` is the server's own command.

```bash
gatehold wrap --name files npx -y @modelcontextprotocol/server-filesystem ~/code
```

`--name` sets the name in the console. Otherwise it is guessed from the command.

## gatehold install

Sets up the hooks of [Code Guard](code-guard.md). `gatehold uninstall` removes them in the same way.

```bash
gatehold install claude-code
gatehold install git
```

For Claude Code, choose `--user` (the default), `--project` or `--managed`. For git, `--global` covers all your
repositories, and `--trailer` adds the agent's session to the messages of its commits.

## gatehold override

Opens a change that [Code Guard](code-guard.md#let-a-blocked-change-happen) blocked in the console, where you confirm that
it may happen.

```bash
gatehold override CG-7KQ2M9XA --reason "Test account, only in the demo"
```

## gatehold notify

`gatehold notify test` shows a [notification](approvals.md#notifications-on-your-computer) on this computer, as you get one when something is
blocked or needs your decision. `gatehold notify off` turns them off on this computer, and `gatehold notify on` turns them on again.

## gatehold review

Checks what a pull request changes with [Code Guard](code-guard.md#pull-requests), and fails if a change in it is
blocked. In GitHub Actions it finds the branch by itself, and shows findings beside their lines.

```bash
gatehold review --pr --base origin/main
```

| Option | What it does |
|---|---|
| `--base` | The branch the pull request goes into |
| `--server`, or `GATEHOLD_URL` | A Gatehold server that checks it, with its ingest token in `GATEHOLD_TOKEN`. Its mode, exceptions and approvals hold |
| `--mode` | Without a server: `strict`, `balanced` or `monitor` |

## gatehold scan

Checks all code in a folder for [malicious code](code-guard.md#check-a-whole-project), without running any of it. The result is
also in the console, under **Code**, **Project checks**. Ends with an error if something looks dangerous.

```bash
gatehold scan ~/path/to/project
```

| Option | What it does |
|---|---|
| `--all` | Also reads installed packages, such as `node_modules` |
| `--local` | Shows the result only in the terminal |

## gatehold status

Says whether the server works, and ends with an error if not. `--url` checks another one.

```bash
gatehold status
```

## gatehold setup-url

Prints a new link for setting up Gatehold, if nobody has yet. It works once, for 30 minutes. Runs on the
server's computer, as it reads the administrator token. With Docker, that token is in the container, so run it there:

```bash
docker compose -p gatehold exec gatehold gatehold setup-url
```

## gatehold admin reset

For someone who cannot log in, even the only administrator. Unlocks and switches on the account, and prints an
invitation link, valid for 24 hours. Using it replaces the password, passkeys and authenticator app. It works on
the data directory directly, so only on the server's computer.

```bash
gatehold admin reset --email you@example.com
```

## gatehold policy test

Shows what policies would have done to calls that were recorded.

```bash
gatehold policy test policy.yaml --days 7
gatehold policy test policy.yaml --replay SESSION
```

## gatehold export

Writes out what is stored: `detections` (the default), `cases` or `messages`.

```bash
gatehold export detections --days 7 --format jsonl --output detections.jsonl
```

`--format` is `jsonl` or `cef`. Without `--output`, the result is printed.

`gatehold export code` writes which agent [changed which code](code-guard.md#who-wrote-what).

`gatehold export aibom` writes the [AI-BOM](aibom.md), with `--format cyclonedx` (the
default) or `csv`.

## gatehold simulate

Replays known attacks against the rules in force now, and says how many would be stopped. Nothing
reaches a server. See [Simulation](simulation.md).

```bash
gatehold simulate
gatehold simulate --scenario GH-03 --agent claude-code
```

`--scenario` is `all` (the default), a detection class such as `GH-03`, or one scenario such as
`GH-03-02`. `--agent` applies that agent's profile and grants; without it, only policies apply. `--json`
prints the results as JSON. It exits with 1 when some scenario was not stopped, so it can fail a
pipeline.

`gatehold policy test`, `gatehold export` and `gatehold simulate` use the API token in `GATEHOLD_API_TOKEN`, or else the
administrator token of the computer they run on.

## gatehold kill

Engages a [kill switch](kill-switches.md): `--agent NAME`, `--server NAME`, `--session ID` or
`--all`, with `--reason`. `--release ID` releases one. It needs `GATEHOLD_API_TOKEN` of an analyst, or of
an administrator to release.

## gatehold up

Runs the server without Docker. `--host` and `--port` set where it listens. For the rest, see
[Configuration](configuration.md).
