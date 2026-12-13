# Gatehold

See what your AI agents do. Stop what they shouldn't.

Gatehold is a self-hosted security monitor for AI agent tool activity (MCP servers and tool
calls). [GATEHOLD_SPEC.md](GATEHOLD_SPEC.md) is the full specification and build plan.

**Status:** Phase 4 (Detection). Gatehold relays and records MCP traffic, keeps an inventory of
agents, servers and tools, and reports threats through its API. It does not yet block anything, and
the console does not yet show any of this.

## Run

```bash
docker compose up --build
```

- API health: http://127.0.0.1:7470/api/health
- Console: http://127.0.0.1:7471

Both ports are published on loopback only. Accounts and roles arrive in Phase 6, so do not expose
them until then.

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

## Inventory

Gatehold lists every agent, MCP server and tool it sees, and keeps each version of a tool's
definition. The API needs the administrator token, which is created in the data directory:

```bash
TOKEN=$(cat ~/.gatehold/data/admin.token)
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7470/api/servers
```

With Docker, set `GATEHOLD_ADMIN_TOKEN` to a long random value for `docker compose` instead.

| Request | Purpose |
|---|---|
| `GET /api/agents` | Agents |
| `GET /api/servers?status=unapproved` | Servers, optionally by status |
| `GET /api/servers/{id}` | One server with its tools, its agents and its current `revision` |
| `PATCH /api/servers/{id}` | `{"status": "approved", "revision": "..."}`, or `blocked` or `unapproved` |
| `GET /api/tools?state=changed` | Tools, most recently changed first. States: `new`, `approved`, `changed` |
| `GET /api/tools/{id}` | One tool with all versions of its definition |
| `POST /api/tools/{id}/approve` | `{"desc_hash": "..."}` accepts a changed definition |

Approving a server approves its tools as they are at that moment. The `revision` proves that you saw
the current ones: if a tool changed while you were looking, the request is refused.

**Blocking a server only records your decision for now.** Its traffic is not stopped until policies
are enforced, in Phase 5.

## Detections

| Class | What it finds |
|---|---|
| GH-01 | Instructions to the agent in what a tool returned |
| GH-02 | Tool definitions with hidden instructions, or changed after approval |
| GH-03 | Sensitive data that was read and then sent out |
| GH-04 | Credentials in calls and results |
| GH-05 | Dangerous actions, such as deleting a database or force-pushing to `main` |
| GH-06 | Loops, bursts and activity unlike the agent's last week |
| GH-07 | Servers and tools that nobody approved |
| GH-08 | Tools that imitate or interfere with those of another server |

When an agent reads injected instructions and then does something dangerous, the two are linked, raised
to critical and put in a case. Serious detections with high confidence always open a case.

| Request | Purpose |
|---|---|
| `GET /api/detections?status=open` | Detections. Also filters by `severity`, `class_code`, `agent_id` and `case_id` |
| `GET /api/detections/{id}` | One detection with its evidence, OWASP and ATLAS references, and advice |
| `PATCH /api/detections/{id}` | `{"status": "resolved"}`, or `false_positive` or `open` |
| `GET /api/detections/rules` | How often each rule was marked as a false positive here |

**Do not expect every attack to be found.** In tests with attacks the detectors had not been written
for, dangerous actions and tampered tools were mostly recognised, but most injected texts were not:
[the corpus](backend/tests/corpus/README.md) has the numbers and a list of known misses. What recent
calls contained is kept in memory only, so a chain of actions that spans a restart is missed.

What counts as a sensitive source, an outside destination or an internal domain is defined in
[catalog.yaml](backend/gatehold/engine/catalog.yaml). To change it, copy the file and name your copy in
`GATEHOLD_CATALOG`. `gatehold wrap` and the server each read it, so set it for both.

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
| `GATEHOLD_CATALOG` | built in | File that replaces the catalog of sources and destinations |
| `GATEHOLD_RETENTION_DAYS` | `30` | Days of events to keep |
| `GATEHOLD_SERVER_URL` | from host and port | Where `gatehold wrap` finds the server |
| `GATEHOLD_INGEST_TOKEN` | created in the data directory | Lets `gatehold wrap` submit events |
| `GATEHOLD_ADMIN_TOKEN` | created in the data directory | Gives full access to the API |
| `GATEHOLD_LOG_LEVEL` | `info` | `debug`, `info`, `warning` or `error` |
| `GATEHOLD_LOG_FORMAT` | `console` | `console` or `json` |

The console reads `GATEHOLD_API_URL` (default `http://127.0.0.1:7470`).

## Licence

[GNU AGPL v3](LICENSE).
