# Command line

Install the command with `uv tool install ./backend` or `pipx install ./backend`.

## gatehold wrap

Runs a local MCP server behind Gatehold. Everything after `wrap` is the server's own command.

```bash
gatehold wrap --name files npx -y @modelcontextprotocol/server-filesystem ~/code
```

`--name` sets the name in the console. Otherwise it is guessed from the command.

## gatehold status

Says whether the server works, and ends with an error if not. `--url` checks another one.

```bash
gatehold status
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

## gatehold up

Runs the server without Docker. `--host` and `--port` set where it listens. For the rest, see
[Configuration](configuration.md).
