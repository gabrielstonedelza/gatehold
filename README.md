# Gatehold

See what your AI agents do. Stop what they shouldn't.

Gatehold is a self-hosted security monitor for AI agent tool activity (MCP servers and tool
calls). [GATEHOLD_SPEC.md](GATEHOLD_SPEC.md) is the full specification and build plan.

**Status:** Phase 9 (Hardening and release). Gatehold relays and records MCP traffic, keeps an
inventory of agents, servers and tools, reports threats, blocks what your policies forbid, and has a
console in which people work on cases. It can send what it finds to a SIEM. It blocks nothing, and sends
nothing to another computer, until you tell it to.

[What Gatehold is](docs/what-is-gatehold.md) explains the problem, the mission and the purpose.
[Privacy](docs/privacy.md): what it records stays on your computer, and there is no telemetry.
[The threat model](docs/threat-model.md) says what Gatehold protects against and what it does not.

## Run
```bash
docker compose up --build
```

Then open the console at http://localhost:7471. It leads you through creating the first administrator,
adding a passkey, and connecting your first MCP server. For that it asks for the administrator token:

```bash
docker compose exec gatehold cat /data/admin.token
```

That file is missing if you set `GATEHOLD_ADMIN_TOKEN`, because then that is the token.

The API is at http://127.0.0.1:7470, for example `/api/health`.

Both ports are published on loopback only. To let others in, put TLS in front, and set
`GATEHOLD_CONSOLE_URL` and `GATEHOLD_ALLOWED_HOSTS` to match.

## Guides

| Guide | What it is about |
|---|---|
| [Get started](docs/start.md) | From nothing to a first detection |
| [Your first week](docs/first-week.md) | From watching to blocking, day by day |
| [The console](docs/console.md) | Every screen, and the keyboard shortcuts |
| [Connect agents](docs/connect.md) | Claude Code, Cursor, remote servers |
| [Policies](docs/policies.md), [detections](docs/detections.md) | What is blocked, and what is reported |
| [Configuration](docs/configuration.md), [command line](docs/command-line.md), [API](docs/api.md) | Reference |
| [Troubleshooting](docs/troubleshooting.md) | When something does not work |

The console has the same guides, under `/docs`.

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
npm run dev              # console on http://localhost:7471
npm run lint && npm run typecheck && npm run build
npm test                 # in a browser, against a server of its own. Needs Chrome, and the build
```

To fill a running server with made-up activity, run `uv run python -m tests.demo` in `backend`. It uses
the same settings as `gatehold wrap`.

## Licence

[GNU AGPL v3](LICENSE).
