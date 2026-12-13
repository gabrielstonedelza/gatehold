# Gatehold

See what your AI agents do. Stop what they shouldn't.

Gatehold is a self-hosted security monitor for AI agent tool activity (MCP servers and tool
calls). [GATEHOLD_SPEC.md](GATEHOLD_SPEC.md) is the full specification and build plan.

**Status:** Phase 2 (Proxy). Gatehold relays and records MCP traffic. It does not yet detect or
block anything, and the console does not yet show what was recorded.

## Run

```bash
docker compose up --build
```

- API health: http://127.0.0.1:7470/api/health
- Console: http://127.0.0.1:7471

Both ports are published on loopback only. There is no authentication until Phase 6, so do not
expose them.

## Put an agent behind Gatehold

**Local (stdio) servers.** Put `gatehold wrap` in front of the server's command. For Claude Code:

```bash
claude mcp add files -- gatehold wrap npx -y @modelcontextprotocol/server-filesystem ~/code
```

For Cursor, in `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "files": {
      "command": "gatehold",
      "args": ["wrap", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/code"]
    }
  }
}
```

If `gatehold` is not on the agent's `PATH`, give its full path. In a checkout that is
`backend/.venv/bin/gatehold`.

The tools keep working when the Gatehold server is down. Events are then saved to disk and
delivered later.

**Remote (Streamable HTTP) servers.** Name them in `~/.gatehold/config.toml`, and restart Gatehold:

```toml
[servers]
github = "https://api.githubcopilot.com/mcp/"
```

Then point the agent at `http://127.0.0.1:7470/mcp/github`, with the same headers it would send to
the server itself. Servers that need an OAuth sign-in through the agent may not work this way yet,
because the sign-in is tied to the server's own address. Access tokens sent as a header do work.

**With Gatehold in Docker,** `gatehold wrap` still runs next to the agent, and the two need a shared
token. Set `GATEHOLD_INGEST_TOKEN` to the same long random value for `docker compose` and in the
environment of `gatehold wrap`. Remote servers go in `GATEHOLD_SERVERS`, as JSON.

### What is stored

Every MCP message, as Parquet files under the data directory. Secrets are recognised and replaced
in memory first, for example with `«redacted:github_token:VcXz»`. Recognition works by known formats
and by names such as `password`, so a secret with neither can be missed. At most 64,000 characters are
kept per message.

## Develop

Needs [uv](https://docs.astral.sh/uv/) and Node.js 22.

```bash
cd backend
uv run gatehold up       # server on 127.0.0.1:7470
uv run gatehold status   # is it healthy?
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
```

```bash
cd web
npm ci
npm run dev              # console on 127.0.0.1:7471
npm run lint && npm run typecheck && npm run build
```

## Configure

Set environment variables, or the same names in lower case without the prefix in
`~/.gatehold/config.toml` (or the file named by `GATEHOLD_CONFIG`). Environment variables win.

| Variable | Default | Meaning |
|---|---|---|
| `GATEHOLD_DATA_DIR` | `~/.gatehold/data` | SQLite database and Parquet events |
| `GATEHOLD_HOST` | `127.0.0.1` | Listen address. Anything but loopback requires TLS |
| `GATEHOLD_PORT` | `7470` | Listen port |
| `GATEHOLD_TLS_CERT`, `GATEHOLD_TLS_KEY` | unset | PEM files. Set both |
| `GATEHOLD_ALLOW_INSECURE_BIND` | `false` | Allow a non-loopback address without TLS |
| `GATEHOLD_ALLOWED_HOSTS` | `["localhost", "127.0.0.1"]` | Accepted `Host` headers |
| `GATEHOLD_SERVERS` | `{}` | Remote MCP servers: names and URLs |
| `GATEHOLD_RETENTION_DAYS` | `30` | Days of events to keep |
| `GATEHOLD_SERVER_URL` | from host and port | Where `gatehold wrap` finds the server |
| `GATEHOLD_INGEST_TOKEN` | created in the data directory | Lets `gatehold wrap` submit events |
| `GATEHOLD_LOG_LEVEL` | `info` | `debug`, `info`, `warning` or `error` |
| `GATEHOLD_LOG_FORMAT` | `console` | `console` or `json` |

The console reads `GATEHOLD_API_URL` (default `http://127.0.0.1:7470`).

## Licence

[GNU AGPL v3](LICENSE).
